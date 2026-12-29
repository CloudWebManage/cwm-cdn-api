import orjson
import pytest

from cwm_cdn_api import api


def tenant_spec(**domain_overrides):
    domain = {
        "name": "test.example.com",
        "cert": "cert",
        "key": "key",
        "tls": {"mode": "provided"},
    }
    domain.update(domain_overrides)
    return {
        "domains": [domain],
        "origins": [{"url": "http://origin.example.com"}],
    }


@pytest.mark.parametrize("mode", ["auto", "gzip", "br", "off"])
def test_validate_per_domain_compression(mode):
    api.validate_spec(tenant_spec(config={"compression": mode}))


@pytest.mark.parametrize("settings", [
    {"compression": "on; return 200"}, {"compression": False},
    {"compression": "br", "COMPRESSION": "off"}, {"COMPRESSION": "bad"},
])
def test_reject_invalid_or_ambiguous_compression(settings):
    with pytest.raises(ValueError, match="compression"):
        api.validate_spec(tenant_spec(config=settings))


@pytest.mark.parametrize("field", [
    "issuerRef",
    "secretName",
    "clusterIssuer",
    "issuer",
    "certificateName",
])
def test_validate_spec_rejects_internal_certificate_fields(field):
    spec = tenant_spec(**{field: "tenant-provided-secret"})
    with pytest.raises(ValueError, match="internal certificate fields"):
        api.validate_spec(spec)


@pytest.mark.parametrize("version", ["TLSv1", "TLSv1.0", "TLSv1.1"])
def test_validate_spec_rejects_unsupported_tls_versions(version):
    spec = tenant_spec(tls={"mode": "provided", "minVersion": version})
    with pytest.raises(ValueError, match="TLSv1.2 or TLSv1.3"):
        api.validate_spec(spec)


def test_validate_spec_accepts_multiple_domains_and_letsencrypt(monkeypatch):
    monkeypatch.setattr(api, "IS_PRIMARY", True)
    spec = tenant_spec()
    spec["domains"].append({
        "name": "customer.example.com",
        "tls": {"mode": "letsencrypt", "redirectHttpToHttps": True},
    })
    api.validate_spec(spec)


def test_validate_spec_rejects_letsencrypt_with_inline_certificate(monkeypatch):
    monkeypatch.setattr(api, "IS_PRIMARY", True)
    spec = tenant_spec(tls={"mode": "letsencrypt"})
    with pytest.raises(ValueError, match="must not include cert or key"):
        api.validate_spec(spec)


def test_validate_spec_rejects_letsencrypt_on_secondary(monkeypatch):
    spec = tenant_spec(name="customer.example.com", cert=None, key=None, tls={"mode": "letsencrypt"})
    monkeypatch.setattr(api, "IS_PRIMARY", False)

    with pytest.raises(ValueError, match="only supported on the primary cluster"):
        api.validate_spec(spec)


@pytest.mark.parametrize("domain", ["localhost", "*.example.com", "-bad.example.com", "bad-.example.com"])
def test_validate_spec_rejects_invalid_letsencrypt_domain(domain, monkeypatch):
    monkeypatch.setattr(api, "IS_PRIMARY", True)
    spec = tenant_spec(name=domain, cert=None, key=None, tls={"mode": "letsencrypt"})
    with pytest.raises(ValueError, match="valid customer-owned domain"):
        api.validate_spec(spec)


def test_validate_spec_rejects_non_object_domain_config():
    with pytest.raises(ValueError, match="config must be an object"):
        api.validate_spec(tenant_spec(config=[]))


def test_validate_spec_rejects_non_object_tls():
    spec = tenant_spec(tls="letsencrypt")
    with pytest.raises(ValueError, match="tls must be an object"):
        api.validate_spec(spec)


def test_certificate_resource_details_only_includes_letsencrypt_domains():
    spec = tenant_spec()
    spec["domains"].append({
        "name": "customer.example.com",
        "tls": {"mode": "letsencrypt"},
    })
    details = api.certificate_resource_details("tenant1", spec)
    assert details == [{
        "domain": "customer.example.com",
        "namespace": "tenant1",
        "certificateName": api._domain_certificate_name(1, "customer.example.com"),
        "secretName": api._domain_certificate_name(1, "customer.example.com"),
        "issuerRef": {"name": "cdn-tenant-certs", "kind": "ClusterIssuer"},
    }]


def test_redacted_domain_includes_tls_status_without_secrets():
    redacted = api._redacted_domain(
        {"name": "test.example.com", "cert": "cert", "key": "key", "tls": {"mode": "provided"}},
        {"test.example.com": {"name": "test.example.com", "mode": "provided", "ready": True}},
    )
    assert "cert" not in redacted
    assert "key" not in redacted
    assert redacted["tlsStatus"]["ready"] is True


@pytest.mark.asyncio
async def test_get_redacts_secrets_and_returns_domain_tls(monkeypatch):
    tenant = {
        "metadata": {"generation": 1},
        "spec": {
            "domains": [{"name": "test.example.com", "cert": "cert", "key": "key"}],
            "origins": [{"url": "http://origin.example.com"}],
        },
        "status": {
            "conditions": [
                {"type": "Progressing", "status": "False"},
                {"type": "Ready", "status": "True", "observedGeneration": 1},
                {"type": "Degraded", "status": "False"},
            ],
            "domainTLS": [{"name": "test.example.com", "mode": "provided", "ready": True}],
        },
    }

    async def fake_status_output(*args, **kwargs):
        return 0, orjson.dumps(tenant)

    monkeypatch.setattr(api, "async_subprocess_status_output", fake_status_output)
    success, result = await api.get("tenant1")
    assert success is True
    assert result["ready"] is True
    assert result["domainTLS"] == tenant["status"]["domainTLS"]
    assert "cert" not in result["domains"][0]
    assert "key" not in result["domains"][0]
    assert result["domains"][0]["tlsStatus"]["ready"] is True


@pytest.mark.asyncio
@pytest.mark.parametrize("observed,ready", [(1, False), (2, True)])
async def test_get_waits_for_current_tenant_generation(monkeypatch, observed, ready):
    tenant = {
        "metadata": {"generation": 2},
        "spec": {},
        "status": {"conditions": [
            {"type": "Progressing", "status": "False"},
            {"type": "Ready", "status": "True", "observedGeneration": observed},
            {"type": "Degraded", "status": "False"},
        ]},
    }

    async def fake_status_output(*args, **kwargs):
        return 0, orjson.dumps(tenant)

    monkeypatch.setattr(api, "async_subprocess_status_output", fake_status_output)
    success, result = await api.get("tenant1")
    assert success and result["ready"] is ready


@pytest.mark.asyncio
async def test_secondary_apply_requires_non_empty_primary_key_before_validation(monkeypatch):
    async def fail_validate_name(name):
        raise AssertionError("validate_name should not be called before secondary auth")

    async def fail_kubectl(*args, **kwargs):
        raise AssertionError("kubectl should not be called")

    monkeypatch.setattr(api, "IS_PRIMARY", False)
    monkeypatch.setattr(api, "ALLOWED_PRIMARY_KEY", "")
    monkeypatch.setattr(api, "validate_name", fail_validate_name)
    monkeypatch.setattr(api, "async_subprocess_status_output", fail_kubectl)

    success, message = await api.apply("tenant1", {"domains": [], "origins": [{"url": "not-a-url"}]})

    assert success is False
    assert message == "Updates are not allowed on this instance"


@pytest.mark.asyncio
async def test_secondary_delete_requires_non_empty_primary_key(monkeypatch):
    async def fail_kubectl(*args, **kwargs):
        raise AssertionError("kubectl should not be called")

    monkeypatch.setattr(api, "IS_PRIMARY", False)
    monkeypatch.setattr(api, "ALLOWED_PRIMARY_KEY", "")
    monkeypatch.setattr(api, "async_subprocess_status_output", fail_kubectl)

    success, message = await api.delete("tenant1")

    assert success is False
    assert message == "Deletes are not allowed on this instance"


@pytest.mark.asyncio
@pytest.mark.parametrize("is_primary", [False, True], ids=["secondary", "primary"])
async def test_missing_tenant_delete_is_idempotent_only_on_secondary(monkeypatch, is_primary):
    async def missing_tenant(*args, **kwargs):
        assert args[:4] == ("kubectl", "delete", "cdntenant.cdn.cloudwm-cdn.com", "tenant1")
        if "--ignore-not-found=true" in args:
            return 0, ""
        return 1, "Error from server (NotFound)"

    monkeypatch.setattr(api, "IS_PRIMARY", is_primary)
    monkeypatch.setattr(api, "ALLOWED_PRIMARY_KEY", "sync-key")
    monkeypatch.setattr(api, "async_subprocess_status_output", missing_tenant)

    success, _ = await api.delete("tenant1", primary_key="sync-key")

    assert success is (not is_primary)


@pytest.mark.asyncio
async def test_secondary_delete_propagates_kubernetes_failure(monkeypatch):
    async def forbidden(*args, **kwargs):
        return 1, "Error from server (Forbidden)"

    monkeypatch.setattr(api, "IS_PRIMARY", False)
    monkeypatch.setattr(api, "ALLOWED_PRIMARY_KEY", "sync-key")
    monkeypatch.setattr(api, "async_subprocess_status_output", forbidden)

    assert await api.delete("tenant1", primary_key="sync-key") == (False, "Error from server (Forbidden)")
