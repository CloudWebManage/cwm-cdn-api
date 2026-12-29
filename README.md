# CWM CDN API

## Usage

Once you run the app, see the API documentation at the app domain under path `/docs`

## Configuration

Configuration values are set as env vars in `.env` file.

You can see the full list of available configuration options in the following files:

* App configuration values: [cwm_cdn_api/config.py](cwm_cdn_api/config.py)
* Web server configuration values: [gunicorn_conf.py](gunicorn_conf.py)

## Response compression

Set `domains[].config.compression` in the tenant spec sent to `/apply`. For
example, add this to an existing domain alongside its name and TLS settings.

```yaml
config:
  compression: auto
```

| Value | Encoding added by the CDN |
| --- | --- |
| `auto` (default) | Negotiate Brotli or gzip with the visitor. Prefer Brotli on a tie. |
| `br` | Brotli only when accepted |
| `gzip` | Gzip only when accepted |
| `"off"` | Disable CDN compression for this domain |

The tenant proxy uses the response MIME type for HTML, CSS, JavaScript, text,
JSON, XML and SVG. Extensionless URLs, query strings, cache hits, misses and
direct origin responses qualify. Known lengths below 1,024 bytes are skipped.
Already encoded responses pass through unchanged. The setting controls
compression added by the proxy and leaves origin compression in place.

Only GET requests without Authorization, Cookie or Range qualify. The proxy
skips responses with Set-Cookie, Content-Range, private or no-store and honors
no-transform on the request or response. For pages that mix secrets and
visitor input, set `Cache-Control: no-transform` at the origin or disable
compression for that domain. A cache bypass alone still allows compression.

## Local Development

Prerequisites:

* Python 3.15.2
* [uv](https://pypi.org/project/uv/)
* Docker
* kubectl connected to a Kubernetes cluster with cwm-cdn-operator and related CRDs installed

Install:

```
uv sync
```

Set configuration values in `.env` file (See Configuration section above for details)

Run the CLI:

```shell
uv run cwm-minio-api --help
```

Run the web app:

```
uv run uvicorn cwm_cdn_api.app:app --reload --factory
```

Access the API Docs at http://localhost:8000/docs

## CDN Load Tests

Install load-test dependencies:

```shell
uv sync --extra load-test
```

Recommended minimal configuration:

```shell
CWM_CDN_API_URL=
CWM_CDN_API_USERNAME=
CWM_CDN_API_PASSWORD=
CWM_CDN_KEEP_TENANTS=true
CWM_CDN_NUM_TENANTS=5
CWM_CDN_EDGE_HOSTS=
CWM_CDN_ORIGIN_URL=
```

Run a smoke test:

```shell
uv run locust -f cwm_cdn_api/load_tests/locustfile.py --processes 2
```

Start tests from the web UI:

http://localhost:8089


Cleanup load-test tenants by prefix:

```shell
uv run cwm-cdn-api load-tests cleanup
```
