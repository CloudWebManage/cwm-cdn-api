ARG PYTHON_VERSION=3.15.2
FROM python:${PYTHON_VERSION} AS build
ARG UV_VERSION=0.13.9
RUN curl -LsSf https://astral.sh/uv/${UV_VERSION}/install.sh | sh
COPY pyproject.toml uv.lock /srv/cwm-cdn-api/
WORKDIR /srv/cwm-cdn-api
RUN ~/.local/bin/uv export --locked --no-emit-project > requirements.txt

FROM python:${PYTHON_VERSION}
ARG KUBECTL_VERSION=v1.37.2
RUN curl -fLsS https://dl.k8s.io/release/${KUBECTL_VERSION}/bin/linux/amd64/kubectl -o /usr/local/bin/kubectl && \
    chmod +x /usr/local/bin/kubectl
RUN mkdir /srv/cwm-cdn-api && adduser --system cwm-cdn-api --home /srv/cwm-cdn-api
COPY --from=build /srv/cwm-cdn-api/requirements.txt /srv/cwm-cdn-api/requirements.txt
RUN pip install --upgrade pip && pip install --no-cache-dir -r /srv/cwm-cdn-api/requirements.txt
WORKDIR /srv/cwm-cdn-api
COPY pyproject.toml gunicorn.conf.py docker_entrypoint.sh ./
COPY --chmod=u=rwX,go=rX cwm_cdn_api ./cwm_cdn_api
RUN pip install --no-cache-dir --no-deps -e .
ARG VERSION=docker-build
RUN echo "VERSION = '${VERSION}'" > cwm_cdn_api/version.py
USER cwm-cdn-api
CMD ["./docker_entrypoint.sh"]
