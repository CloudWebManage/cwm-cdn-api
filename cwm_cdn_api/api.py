import os
import re
import subprocess
import tempfile
from datetime import datetime, timezone
from copy import deepcopy
import time
import asyncio
from urllib.parse import urlsplit, urlunsplit

import orjson
import requests

from .common import async_subprocess_check_output, async_subprocess_status_output
from .config import NAMESPACE, ALLOWED_PRIMARY_KEY, IS_PRIMARY, POP_ID
from .validation import validate_tenant_spec


FORBIDDEN_TENANT_FIELDS = {
    'issuerRef', 'secretName', 'certificate', 'certificates', 'dnsNames',
    'commonName', 'duration', 'renewBefore', 'usages', 'privateKey',
    'keystores', 'subject', 'isCA', 'acme', 'solver', 'solvers',
    'clusterIssuer', 'issuer', 'certificateName', 'generatedSecretName',
}
SUPPORTED_TLS_MODES = {'provided', 'letsencrypt'}
SUPPORTED_TLS_VERSIONS = {'TLSv1.2', 'TLSv1.3'}
DNS_LABEL_RE = re.compile(r'^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$', re.IGNORECASE)


DEFAULT_ORIGIN_HEALTH_CHECK = {
    "enabled": True,
    "path": "/",
    "expectedStatus": 200,
    "timeout": "2s",
}


def parse_duration_seconds(value, default):
    if value in (None, ""):
        value = default
    value = str(value)
    multipliers = {"ms": 0.001, "s": 1, "m": 60, "h": 3600}
    for suffix, multiplier in multipliers.items():
        if value.endswith(suffix):
            number = value[:-len(suffix)]
            break
    else:
        number, multiplier = value, 1
    try:
        seconds = float(number) * multiplier
    except Exception as e:
        raise ValueError(f"Invalid duration value: {value}") from e
    if seconds <= 0:
        raise ValueError(f"Duration value must be positive: {value}")
    return seconds


def parse_origin_url(origin_url):
    parsed = urlsplit(origin_url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid origin URL: {origin_url}")
    return parsed


def validate_origins(origins):
    if not origins:
        raise ValueError("At least one origin is required")
    for origin in origins:
        parse_origin_url(origin.get("url", ""))
        health = origin.get("healthCheck", {})
        if not isinstance(health, dict):
            raise ValueError("healthCheck must be an object")
        for field in ("healthyThreshold", "unhealthyThreshold"):
            if field in health and (type(health[field]) is not int or not 1 <= health[field] <= 2147483647):
                raise ValueError(f"healthCheck.{field} must be a positive int32")
    if len(origins) > 1:
        for origin in origins:
            parsed = parse_origin_url(origin.get("url", ""))
            if parsed.path not in ("", "/"):
                raise ValueError("Path-prefixed origin URLs are not supported with multiple origins")


def origin_name(origin, index):
    return origin.get("name") or f"origin-{index}"


def get_origin_health_check(origin):
    health_check = {**DEFAULT_ORIGIN_HEALTH_CHECK, **origin.get("healthCheck", {})}
    health_check["enabled"] = health_check.get("enabled") is not False
    health_check["expectedStatus"] = int(health_check.get("expectedStatus", 200))
    health_check["timeoutSeconds"] = parse_duration_seconds(health_check.get("timeout"), DEFAULT_ORIGIN_HEALTH_CHECK["timeout"])
    path = health_check.get("path") or "/"
    if not path.startswith("/"):
        raise ValueError("Origin health check path must start with /")
    health_check["path"] = path
    return health_check


def build_origin_health_url(origin_url, health_path):
    parsed = parse_origin_url(origin_url)
    return urlunsplit((parsed.scheme, parsed.netloc, health_path, "", ""))


def check_origin_health(origin, index):
    name = origin_name(origin, index)
    origin_url = origin.get("url", "")
    checked_at = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    health_check = get_origin_health_check(origin)
    if not health_check["enabled"]:
        return {
            "name": name,
            "url": origin_url,
            "healthy": True,
            "statusCode": None,
            "latencyMs": 0,
            "checkedAt": checked_at,
            "message": "health check disabled",
        }
    health_url = build_origin_health_url(origin_url, health_check["path"])
    start = time.monotonic()
    try:
        response = requests.get(health_url, timeout=health_check["timeoutSeconds"], allow_redirects=False)
        latency_ms = int((time.monotonic() - start) * 1000)
        healthy = response.status_code == health_check["expectedStatus"]
        return {
            "name": name,
            "url": origin_url,
            "healthy": healthy,
            "statusCode": response.status_code,
            "latencyMs": latency_ms,
            "checkedAt": checked_at,
            "message": "" if healthy else f"unexpected status {response.status_code}",
        }
    except requests.RequestException as e:
        latency_ms = int((time.monotonic() - start) * 1000)
        return {
            "name": name,
            "url": origin_url,
            "healthy": False,
            "statusCode": None,
            "latencyMs": latency_ms,
            "checkedAt": checked_at,
            "message": str(e),
        }


async def reserved_names_iterator():
    tenants = set([n async for n in list_iterator()])
    for n in (await async_subprocess_check_output('kubectl', 'get', 'ns', '-oname')).splitlines():
        if n.startswith('namespace/'):
            n = n.split('/', 1)[1]
            if n not in tenants:
                yield n


async def validate_name(name):
    async for reserved_name in reserved_names_iterator():
        if name == reserved_name:
            raise ValueError(f'Tenant name "{name}" is not allowed')


def _find_forbidden_fields(value, path='spec'):
    if isinstance(value, dict):
        for key, child in value.items():
            child_path = f'{path}.{key}'
            if key in FORBIDDEN_TENANT_FIELDS:
                yield child_path
            yield from _find_forbidden_fields(child, child_path)
    elif isinstance(value, list):
        for i, child in enumerate(value):
            yield from _find_forbidden_fields(child, f'{path}[{i}]')


def _domain_tls(domain):
    tls = domain.get('tls') or {}
    mode = tls.get('mode') or 'provided'
    min_version = tls.get('minVersion') or 'TLSv1.2'
    max_version = tls.get('maxVersion') or 'TLSv1.3'
    return tls, mode, min_version, max_version


def _is_valid_domain_name(name):
    if not isinstance(name, str) or not name or len(name) > 253:
        return False
    name = name.rstrip('.')
    if not name or '*' in name:
        return False
    labels = name.split('.')
    if len(labels) < 2:
        return False
    return all(DNS_LABEL_RE.match(label) for label in labels)


def validate_spec(spec):
    if not isinstance(spec, dict):
        raise ValueError('Tenant spec must be an object')

    forbidden = sorted(_find_forbidden_fields(spec))
    if forbidden:
        raise ValueError(f'Tenant spec contains internal certificate fields: {", ".join(forbidden)}')

    domains = spec.get('domains')
    if not isinstance(domains, list) or not domains:
        raise ValueError('Tenant spec must include at least one domain')

    for i, domain in enumerate(domains):
        if not isinstance(domain, dict):
            raise ValueError(f'domains[{i}] must be an object')
        if not domain.get('name'):
            raise ValueError(f'domains[{i}].name is required')
        # The operator uppercases domain.config keys when rendering D<n>_*.
        config = domain.get("config", {})
        if not isinstance(config, dict):
            raise ValueError(f"domains[{i}].config must be an object")
        modes = [value for key, value in config.items() if key.upper() == "COMPRESSION"]
        if len(modes) > 1 or (modes and modes[0] not in ("auto", "br", "gzip", "off")):
            raise ValueError(f"domains[{i}].config.compression must be one of auto, br, gzip, off")
        if 'tls' in domain and domain['tls'] is not None and not isinstance(domain['tls'], dict):
            raise ValueError(f'domains[{i}].tls must be an object')
        tls, mode, min_version, max_version = _domain_tls(domain)
        if mode not in SUPPORTED_TLS_MODES:
            raise ValueError(f'domains[{i}].tls.mode must be one of: letsencrypt, provided')
        if min_version not in SUPPORTED_TLS_VERSIONS:
            raise ValueError(f'domains[{i}].tls.minVersion must be TLSv1.2 or TLSv1.3')
        if max_version not in SUPPORTED_TLS_VERSIONS:
            raise ValueError(f'domains[{i}].tls.maxVersion must be TLSv1.2 or TLSv1.3')
        if min_version == 'TLSv1.3' and max_version == 'TLSv1.2':
            raise ValueError(f'domains[{i}].tls.minVersion cannot be greater than maxVersion')
        if mode == 'provided' and (not domain.get('cert') or not domain.get('key')):
            raise ValueError(f'domains[{i}] with tls.mode=provided requires cert and key')
        if mode == 'letsencrypt':
            if not IS_PRIMARY:
                raise ValueError(f'domains[{i}] with tls.mode=letsencrypt is only supported on the primary cluster')
            if domain.get('cert') or domain.get('key'):
                raise ValueError(f'domains[{i}] with tls.mode=letsencrypt must not include cert or key')
            if not _is_valid_domain_name(domain.get('name')):
                raise ValueError(f'domains[{i}].name must be a valid customer-owned domain for tls.mode=letsencrypt')

    origins = spec.get('origins')
    if not isinstance(origins, list) or not origins:
        raise ValueError('Tenant spec must include at least one origin')


def _redacted_domain(domain, tls_status_by_name):
    redacted = {k: v for k, v in domain.items() if k not in ('cert', 'key')}
    tls_status = tls_status_by_name.get(domain.get('name'))
    if tls_status:
        redacted['tlsStatus'] = tls_status
    return redacted


def _sanitize_secondary_sync(statuses):
    if not isinstance(statuses, list):
        return []
    allowed = {
        'name', 'status', 'desiredHash', 'syncedHash', 'lastAttemptTime',
        'lastSuccessTime', 'lastError', 'latencySeconds', 'observedGeneration',
    }
    sanitized = []
    for status in statuses:
        if not isinstance(status, dict):
            continue
        item = {key: status[key] for key in allowed if key in status}
        if 'latencySeconds' in item and isinstance(item['latencySeconds'], str):
            try:
                item['latencySeconds'] = float(item['latencySeconds'])
            except ValueError:
                pass
        if status.get('url'):
            parsed = urlsplit(status['url'])
            if parsed.scheme and parsed.hostname:
                host = parsed.hostname
                if parsed.port:
                    host = f'{host}:{parsed.port}'
                item['target'] = urlunsplit((parsed.scheme, host, '', '', ''))
            else:
                item['target'] = status['url']
        sanitized.append(item)
    return sanitized


def certificate_resource_details(name, spec):
    details = []
    for i, domain in enumerate(spec.get('domains', [])):
        _, mode, _, _ = _domain_tls(domain)
        if mode != 'letsencrypt':
            continue
        details.append({
            'domain': domain.get('name'),
            'namespace': name,
            'certificateName': _domain_certificate_name(i, domain.get('name', '')),
            'secretName': _domain_certificate_name(i, domain.get('name', '')),
            'issuerRef': {'name': 'cdn-tenant-certs', 'kind': 'ClusterIssuer'},
        })
    return details


def _domain_certificate_name(index, domain_name):
    import hashlib
    return f'tenant-domain-{index}-{hashlib.sha256(domain_name.encode()).hexdigest()[:12]}'


def validate_admin_primary_key(primary_key):
    if not primary_key or primary_key != ALLOWED_PRIMARY_KEY:
        raise ValueError('Valid primary_key is required for platform-admin debug output')


async def apply(name, spec):
    spec = deepcopy(spec)
    primary_key = spec.pop("primaryKey", "")
    if not IS_PRIMARY and (not ALLOWED_PRIMARY_KEY or not primary_key or primary_key != ALLOWED_PRIMARY_KEY):
        return False, 'Updates are not allowed on this instance'
    await validate_name(name)
    try:
        validate_origins(spec.get("origins", []))
    except ValueError as e:
        return False, str(e)
    try:
        validate_tenant_spec(spec)
    except ValueError as exc:
        return False, str(exc)
    try:
        validate_spec(spec)
    except ValueError as e:
        return False, str(e)
    o = {
        'apiVersion': 'cdn.cloudwm-cdn.com/v1',
        'kind': 'CdnTenant',
        'metadata': {
            'name': name,
            'namespace': NAMESPACE,
        },
        'spec': spec,
    }
    with tempfile.TemporaryDirectory() as tmpdir:
        with open(os.path.join(tmpdir, f'{name}.json'), 'wb') as f:
            f.write(orjson.dumps(o))
        status, output = await async_subprocess_status_output(
            'kubectl', 'apply', '-f', f'{name}.json',
            stderr=subprocess.STDOUT, cwd=tmpdir
        )
    return (status == 0), output


async def delete(name, primary_key=""):
    if not IS_PRIMARY and (not ALLOWED_PRIMARY_KEY or not primary_key or primary_key != ALLOWED_PRIMARY_KEY):
        return False, 'Deletes are not allowed on this instance'
    command = ['kubectl', 'delete', 'cdntenant.cdn.cloudwm-cdn.com', name, '-n', NAMESPACE, '--wait=false']
    if not IS_PRIMARY:
        # The primary can retry after the secondary already completed the delete.
        command.append('--ignore-not-found=true')
    status, output = await async_subprocess_status_output(*command, stderr=subprocess.STDOUT)
    return (status == 0), output


async def get(name):
    status, output = await async_subprocess_status_output(
        'kubectl', 'get', 'cdntenant.cdn.cloudwm-cdn.com', name, '-n', NAMESPACE, '-o', 'json',
        stderr=subprocess.STDOUT
    )
    if status == 0:
        o = orjson.loads(output)
        conditions = {
            condition['type']: condition
            for condition in o.get('status', {}).get('conditions', [])
            if condition['type'] != 'SecondariesSynced' or IS_PRIMARY
        }
        # Immediately after an update, the previous policy can still be Ready.
        ready_condition = conditions.get("Ready", {})
        ready = (
            conditions.get("Progressing", {}).get("status") == "False"
            and ready_condition.get("status") == "True"
            and ready_condition.get("observedGeneration") == o["metadata"]["generation"]
            and conditions.get("Degraded", {}).get("status") == "False"
        )
        secondary_sync = _sanitize_secondary_sync(o.get('status', {}).get('secondarySync')) if IS_PRIMARY else None
        tls_status_by_name = {
            status['name']: status for status in o.get('status', {}).get('domainTLS', [])
        }
        return True, {
            'domains': [_redacted_domain(domain, tls_status_by_name) for domain in o['spec'].get('domains', [])],
            'origins': [
                origin for origin in o['spec'].get('origins', [])
            ],
            'domainTLS': o.get('status', {}).get('domainTLS', []),
            'ready': ready,
            'conditions': conditions,
            **({'secondarySync': secondary_sync} if secondary_sync is not None else {}),
        }
    else:
        return False, output


async def get_tenant_object(name):
    status, output = await async_subprocess_status_output(
        'kubectl', 'get', 'cdntenant.cdn.cloudwm-cdn.com', name, '-n', NAMESPACE, '-o', 'json',
        stderr=subprocess.STDOUT
    )
    if status != 0:
        return False, output
    return True, orjson.loads(output)


async def debug_certificates(name, primary_key):
    try:
        validate_admin_primary_key(primary_key)
    except ValueError as e:
        return False, str(e)
    status, output = await async_subprocess_status_output(
        'kubectl', 'get', 'cdntenant.cdn.cloudwm-cdn.com', name, '-n', NAMESPACE, '-o', 'json',
        stderr=subprocess.STDOUT
    )
    if status != 0:
        return False, output
    o = orjson.loads(output)
    return True, {
        'certificates': certificate_resource_details(name, o.get('spec', {})),
    }


async def origins_health(name):
    status, output = await async_subprocess_status_output(
        'kubectl', 'get', 'cdntenant.cdn.cloudwm-cdn.com', name, '-n', NAMESPACE, '-o', 'json',
        stderr=subprocess.STDOUT
    )
    if status != 0:
        return False, output
    tenant = orjson.loads(output)
    origins = tenant.get("spec", {}).get("origins", [])
    try:
        validate_origins(origins)
        return True, await asyncio.gather(*[
            asyncio.to_thread(check_origin_health, origin, index)
            for index, origin in enumerate(origins)
        ])
    except ValueError as e:
        return False, str(e)


async def list_iterator():
    status, output = await async_subprocess_status_output(
        'kubectl', 'get', 'cdntenant.cdn.cloudwm-cdn.com', '-oname', '-n', NAMESPACE,
        stderr=subprocess.STDOUT
    )
    if status == 0:
        for name in output.splitlines():
            if name:
                yield name.split('/', 1)[1]
    else:
        raise Exception(output)


def parse_pod_status(pod):
    creation_timestamp = pod['metadata']['creationTimestamp']
    image = pod['spec']['containers'][0]['image']
    image_tag = image.split(':')[-1] if ':' in image else 'latest'
    status_phase = pod['status']['phase']
    ready = False
    for condition in pod.get('status', {}).get('conditions', []):
        if condition.get('type') == 'Ready':
            ready = condition.get('status') == 'True'
    return {
        'creation_timestamp': creation_timestamp,
        'image_tag': image_tag,
        'status_phase': status_phase,
        'ready': ready,
    }


def _check_from_pods(name, pods, expected_min=1, severity='critical'):
    ready = sum(1 for pod in pods if pod.get('ready'))
    total = len(pods)
    if total == 0:
        status = 'unhealthy'
    elif ready >= expected_min:
        status = 'healthy'
    elif ready > 0:
        status = 'degraded'
    else:
        status = 'unhealthy'
    return {
        'name': name,
        'status': status,
        'severity': severity,
        'message': f'{ready}/{total} pods ready',
        'observedAt': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
    }


def _rollup_pop_health(checks):
    if not checks:
        return 'unknown'
    if any(check['status'] == 'unknown' for check in checks):
        return 'unknown'
    if any(check['severity'] == 'critical' and check['status'] == 'unhealthy' for check in checks):
        return 'unhealthy'
    if any(check['status'] in ('degraded', 'unhealthy') for check in checks):
        return 'degraded'
    return 'healthy'


async def _get_pods(namespace):
    return orjson.loads(await async_subprocess_check_output(
        'kubectl', '-n', namespace, 'get', 'pods', '-o', 'json'
    ))['items']


async def components_status():
    res = {
        'cache': {},
        'edge': {},
        'operator': [],
    }
    checks = []
    evaluated_at = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    try:
        cache_pods = await _get_pods('cdn-cache')
        cache_shards = []
        for pod in cache_pods:
            metadata = pod['metadata']
            app = metadata.get('labels', {}).get('app') or metadata['name'].split('-')[0]
            status = parse_pod_status(pod)
            res['cache'].setdefault(app, []).append(status)
            # Shard names are configurable. The chart always names the container "cache".
            if any(container.get('name') == 'cache' for container in pod['spec']['containers']):
                cache_shards.append(status)
        cache_router = res['cache'].get('router', [])
        checks.append(_check_from_pods('cache-router-ready', cache_router, severity='critical'))
        checks.append(_check_from_pods('cache-shards-ready', cache_shards, severity='warning'))
    except Exception as exc:
        checks.append({
            'name': 'cache-kubernetes-api', 'status': 'unknown', 'severity': 'critical',
            'message': str(exc), 'observedAt': evaluated_at,
        })
    try:
        edge_pods = await _get_pods('cdn-edge')
        for pod in edge_pods:
            res['edge'].setdefault(pod['metadata']['name'].split('-')[2], []).append(parse_pod_status(pod))
        for component in ('nginx', 'coredns', 'zonewriter'):
            checks.append(_check_from_pods(f'edge-{component}-ready', res['edge'].get(component, []), severity='critical'))
    except Exception as exc:
        checks.append({
            'name': 'edge-kubernetes-api', 'status': 'unknown', 'severity': 'critical',
            'message': str(exc), 'observedAt': evaluated_at,
        })
    try:
        operator_pods = await _get_pods('cwm-cdn-operator-system')
        for pod in operator_pods:
            res['operator'].append(parse_pod_status(pod))
        checks.append(_check_from_pods('operator-ready', res['operator'], severity='critical'))
    except Exception as exc:
        checks.append({
            'name': 'operator-kubernetes-api', 'status': 'unknown', 'severity': 'critical',
            'message': str(exc), 'observedAt': evaluated_at,
        })
    checks.append({
        'name': 'cdn-api-ready', 'status': 'healthy', 'severity': 'critical',
        'message': 'CDN API process is serving components-status', 'observedAt': evaluated_at,
    })
    res['popHealth'] = {
        'schemaVersion': 'cdn_pop_health_v1',
        'popId': POP_ID,
        'status': _rollup_pop_health(checks),
        'evaluatedAt': evaluated_at,
        'checks': checks,
    }
    return res
