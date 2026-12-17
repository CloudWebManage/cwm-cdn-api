import os
import uuid
import subprocess

import orjson
import dotenv
import pytest
import requests
from retry import retry
from prometheus_client.parser import text_string_to_metric_families


dotenv.load_dotenv()

pytestmark = pytest.mark.skipif(
    os.getenv("DEPLOYED_E2E") != "yes", reason="Set DEPLOYED_E2E=yes to test the deployed environment",
)


PRIMARY_API_URL = os.getenv("PRIMARY_API_URL")
PRIMARY_API_USERNAME = os.getenv("PRIMARY_API_USERNAME")
PRIMARY_API_PASSWORD = os.getenv("PRIMARY_API_PASSWORD")
PRIMARY_EDGE_DOMAIN = os.getenv("PRIMARY_EDGE_DOMAIN")
PRIMARY_KUBECONFIG = os.getenv("PRIMARY_KUBECONFIG")
SECONDARY_API_URL = os.getenv("SECONDARY_API_URL")
SECONDARY_API_USERNAME = os.getenv("SECONDARY_API_USERNAME")
SECONDARY_API_PASSWORD = os.getenv("SECONDARY_API_PASSWORD")
SECONDARY_EDGE_DOMAIN = os.getenv("SECONDARY_EDGE_DOMAIN")
SECONDARY_KUBECONFIG = os.getenv("SECONDARY_KUBECONFIG")


HTTPBIN_URL = os.getenv('HTTPBIN_URL') or 'https://httpbin.org'


def cdn_request_primary(method, path, **kwargs):
    return requests.request(
        method, f'{PRIMARY_API_URL}/{path}', timeout=10,
        auth=(PRIMARY_API_USERNAME, PRIMARY_API_PASSWORD), **kwargs
    )


def desired_images(kubeconfig, namespace, kind):
    # Read only workload names, container roles and image references.
    rows = subprocess.check_output([
        "kubectl", "--kubeconfig", kubeconfig, "--request-timeout=15s", "-n", namespace, "get", kind,
        "-o", 'jsonpath={range .items[*]}{.metadata.name}{" "}{.spec.template.spec.containers[0].name}'
              '{" "}{.spec.template.spec.containers[0].image}{"\\n"}{end}',
    ], text=True)
    return {name: (role, image.rsplit(":", 1)[-1]) for name, role, image in (row.split() for row in rows.splitlines())}


def get_api_status(api_url, username, password, kubeconfig):
    res = requests.get(f'{api_url}/components-status', auth=(username, password), timeout=10)
    if res.status_code != 200:
        return False, f'Error calling API: {res.status_code} {res.text}'
    res = res.json()

    # Workload specs are the desired versions. The API reports the running pods,
    # which can lag behind, especially for the OnDelete edge DaemonSets.
    cache = desired_images(kubeconfig, "cdn-cache", "deployments")
    edge = desired_images(kubeconfig, "cdn-edge", "daemonsets")
    operator = desired_images(kubeconfig, "cwm-cdn-operator-system", "deployments")
    shards = [name for name, (role, _) in cache.items() if role == "cache"]
    if len(shards) != 3:
        return False, f"Expected 3 cache shards, got {len(shards)}"

    checks = []
    for name in [*shards, "router"]:
        checks.append((name, res["cache"].get(name, []), 1, cache[name][1]))
    for name in ("coredns", "nginx", "zonewriter"):
        checks.append((name, res["edge"].get(name, []), 3, edge[f"cdn-edge-{name}"][1]))
    checks.append(("operator", res["operator"], 1, operator["cwm-cdn-operator-controller-manager"][1]))
    problems = []
    for name, pods, count, tag in checks:
        ready = sum(pod["ready"] for pod in pods)
        if len(pods) != count or ready != count:
            problems.append(f"Expected {count} ready {name} pods, got {ready}/{len(pods)}")
        tags = {pod["image_tag"] for pod in pods}
        if tags != {tag}:
            problems.append(f"{name} image tag mismatch: expected {tag}, got {tags}")
    return not problems, ", ".join(problems)


def edge_request(edge_ip, tenant_domain, path):
    cmd = ['curl', '-vk', '--noproxy', tenant_domain, '--max-time', '15', '--resolve', f'{tenant_domain}:443:{edge_ip}', '-H', f'Host: {tenant_domain}', f'https://{tenant_domain}/{path}']
    print(' '.join(cmd))
    p = subprocess.run(cmd, capture_output=True, text=True)
    return p.returncode == 0, p.stderr, p.stdout


class AnythingEdgeRequestRetryException(Exception):
    pass


@retry(AnythingEdgeRequestRetryException, tries=20, delay=3)
def check_anything_edge_request(edge_ip, tenant_domain):
    ok, err, out = edge_request(edge_ip, tenant_domain, f'anything/{tenant_domain}')
    if not ok:
        print(f'Edge request failed, retrying... Error: {err}')
        raise AnythingEdgeRequestRetryException(f'Edge request failed: {err}')
    status_ok = False
    for line in err.splitlines():
        if line.strip() == '< HTTP/1.1 200 OK':
            status_ok = True
            break
    if not status_ok:
        print(f'Edge request did not return 200 OK, retrying... Error: {err}')
        raise AnythingEdgeRequestRetryException(f'Edge request did not return 200 OK: {err}')
    res = orjson.loads(out)
    assert res['url'] == f'{HTTPBIN_URL}/anything/{tenant_domain}', 'Unexpected URL in response'


def get_node_external_ip(kubeconfig, node_name):
    res = orjson.loads(subprocess.check_output(['kubectl', '--kubeconfig', kubeconfig, 'get', 'nodes', node_name, '-o', 'json']))
    for addr in res['status']['addresses']:
        if addr['type'] == 'ExternalIP':
            return addr['address']
    return None


def get_pod_name_on_node(kubeconfig, node_name, namespace_name, label_selector):
    res = orjson.loads(subprocess.check_output([
        'kubectl', '--kubeconfig', kubeconfig, 'get', 'pods', '-n', namespace_name, '-l', label_selector, '-o', 'json',
        '--field-selector', f'spec.nodeName={node_name}'
    ]))
    assert len(res['items']) == 1, f'Expected 1 pod on node {node_name} with label {label_selector}, got {len(res["items"])}'
    return res['items'][0]['metadata']['name']


def get_metric_sample_labels_from_exec(kubeconfig, pod_name, namespace_name):
    out = subprocess.check_output([
        'kubectl', '--kubeconfig', kubeconfig, 'exec', '-n', namespace_name, pod_name, '--',
        'curl', '-s', 'http://localhost:9999/metrics'
    ], text=True)
    sample_labels = {}
    for metric in text_string_to_metric_families(out):
        for sample in metric.samples:
            labels_str = ','.join(f'{k}={sample.labels[k]}' for k in sorted(sample.labels))
            sample_labels.setdefault(sample.name, {})[labels_str] = sample.value
    return sample_labels


@pytest.fixture(scope="module", autouse=True)
def require_deployed_credentials():
    for role in ("PRIMARY", "SECONDARY"):
        for key in ("API_URL", "API_USERNAME", "API_PASSWORD", "KUBECONFIG"):
            name = f"{role}_{key}"
            if not os.getenv(name):
                pytest.fail(f"Missing {name} for DEPLOYED_E2E")


def test_tenant_edge_requests_and_metrics():
    print(f'Starting Deployed E2E Tests on Primary: {PRIMARY_API_URL} and Secondary: {SECONDARY_API_URL}')
    with open(os.path.join(os.path.dirname(__file__), 'test_tenant.json'), 'r') as f:
        tenant = orjson.loads(f.read())
    tenant_name = 'de2e-' + uuid.uuid4().hex + '-t'
    print(f'Using test tenant name: {tenant_name}')
    tenant['domains'][0]['name'] = tenant_domain = f'{tenant_name}.example.com'
    tenant['origins'][0]['url'] = HTTPBIN_URL
    res = cdn_request_primary('GET', 'get', params={'cdn_tenant_name': tenant_name})
    assert res.status_code != 200, 'Test tenant should not exist yet'
    res = cdn_request_primary('POST', 'apply', params={'cdn_tenant_name': tenant_name}, json=tenant)
    assert res.status_code == 200, f'Error applying test tenant: {res.status_code} {res.text}'
    try:
        # collect data before making a request to the tenant
        primary_node_external_ip = get_node_external_ip(PRIMARY_KUBECONFIG, 'cdn1')
        print(f'Primary edge node cdn1 external IP: {primary_node_external_ip}')
        secondary_node_external_ip = get_node_external_ip(SECONDARY_KUBECONFIG, 'cdn1')
        print(f'Secondary edge node cdn1 external IP: {secondary_node_external_ip}')
        primary_edge_nginx_pod_name = get_pod_name_on_node(PRIMARY_KUBECONFIG, 'cdn1', 'cdn-edge', 'app=cdn-edge-nginx')
        print(f'Primary edge nginx pod on cdn1: {primary_edge_nginx_pod_name}')
        secondary_edge_nginx_pod_name = get_pod_name_on_node(SECONDARY_KUBECONFIG, 'cdn1', 'cdn-edge', 'app=cdn-edge-nginx')
        print(f'Secondary edge nginx pod on cdn1: {secondary_edge_nginx_pod_name}')
        primary_edge_nginx_metrics_before = get_metric_sample_labels_from_exec(PRIMARY_KUBECONFIG, primary_edge_nginx_pod_name, 'cdn-edge')
        secondary_edge_nginx_metrics_before = get_metric_sample_labels_from_exec(SECONDARY_KUBECONFIG, secondary_edge_nginx_pod_name, 'cdn-edge')

        # make requests to the tenant on both primary and secondary edges
        check_anything_edge_request(primary_node_external_ip, tenant_domain)
        check_anything_edge_request(secondary_node_external_ip, tenant_domain)

        # collect data after making requests to the tenant
        primary_edge_nginx_metrics_after = get_metric_sample_labels_from_exec(PRIMARY_KUBECONFIG, primary_edge_nginx_pod_name, 'cdn-edge')
        secondary_edge_nginx_metrics_after = get_metric_sample_labels_from_exec(SECONDARY_KUBECONFIG, secondary_edge_nginx_pod_name, 'cdn-edge')
        primary_tenant_metrics_after = get_metric_sample_labels_from_exec(PRIMARY_KUBECONFIG, 'deploy/tenant', tenant_name)
        secondary_tenant_metrics_after = get_metric_sample_labels_from_exec(SECONDARY_KUBECONFIG, 'deploy/tenant', tenant_name)

        # verify the data

        # cdn edge connections
        primary_tenant_stream_connections_before = primary_edge_nginx_metrics_before.get('nginx_stream_connections_total', {}).get(f'server_name={tenant_domain}') or 0
        primary_tenant_stream_connections_after = primary_edge_nginx_metrics_after.get('nginx_stream_connections_total', {}).get(f'server_name={tenant_domain}') or 0
        assert primary_tenant_stream_connections_after - primary_tenant_stream_connections_before >= 1, \
            f'Primary edge nginx stream connections did not increase for tenant {tenant_domain}: before={primary_tenant_stream_connections_before}, after={primary_tenant_stream_connections_after}'
        secondary_tenant_stream_connections_before = secondary_edge_nginx_metrics_before.get('nginx_stream_connections_total', {}).get(f'server_name={tenant_domain}') or 0
        secondary_tenant_stream_connections_after = secondary_edge_nginx_metrics_after.get('nginx_stream_connections_total', {}).get(f'server_name={tenant_domain}') or 0
        assert secondary_tenant_stream_connections_after - secondary_tenant_stream_connections_before >= 1, \
            f'Secondary edge nginx stream connections did not increase for tenant {tenant_domain}: before={secondary_tenant_stream_connections_before}, after={secondary_tenant_stream_connections_after}'

        # tenant front http requests
        primary_tenant_front_requests = primary_tenant_metrics_after.get('nginx_http_requests_total', {}).get(f'host={tenant_domain},status=200') or 0
        assert primary_tenant_front_requests >= 1, \
            f'Primary tenant front http requests metric not found or zero for tenant {tenant_domain}'
        secondary_tenant_front_requests = secondary_tenant_metrics_after.get('nginx_http_requests_total', {}).get(f'host={tenant_domain},status=200') or 0
        assert secondary_tenant_front_requests >= 1, \
            f'Secondary tenant front http requests metric not found or zero for tenant {tenant_domain}'

        # tenant origin http requests
        primary_tenant_origin_requests = primary_tenant_metrics_after.get('nginx_http_requests_total', {}).get(f'host=_,status=200') or 0
        assert primary_tenant_origin_requests >= 1, \
            f'Primary tenant origin http requests metric not found or zero for tenant {tenant_domain}'
        secondary_tenant_origin_requests = secondary_tenant_metrics_after.get('nginx_http_requests_total', {}).get(f'host=_,status=200') or 0
        assert secondary_tenant_origin_requests >= 1, \
            f'Secondary tenant origin http requests metric not found or zero for tenant {tenant_domain}'
    finally:
        res = cdn_request_primary('POST', 'delete', params={'cdn_tenant_name': tenant_name})
        assert res.status_code == 200, f'Error deleting test tenant: {res.status_code} {res.text}'
        print('Cleaned up test tenant')


@pytest.mark.parametrize("role", ["primary", "secondary"])
def test_deployed_components_match_workloads(role):
    if role == "primary":
        ok, message = get_api_status(PRIMARY_API_URL, PRIMARY_API_USERNAME, PRIMARY_API_PASSWORD, PRIMARY_KUBECONFIG)
    else:
        ok, message = get_api_status(SECONDARY_API_URL, SECONDARY_API_USERNAME, SECONDARY_API_PASSWORD, SECONDARY_KUBECONFIG)
    assert ok, message
