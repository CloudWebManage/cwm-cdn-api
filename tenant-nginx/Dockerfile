FROM ghcr.io/cloudwebmanage/cwm-iac-openresty:dce0f2eba53aedfe44104f7a2facc0bf21181a47 AS openresty

# Build only the filter against the patched Nginx sources from this OpenResty
# release. Link the system Brotli libraries already present in the runtime.
FROM openresty AS brotli-build
WORKDIR /build
RUN apk add --no-cache build-base linux-headers pcre2-dev zlib-dev brotli-dev
RUN curl -fsSL --retry 3 https://openresty.org/download/openresty-1.31.8.1.tar.gz -o openresty.tar.gz && \
    echo "b569c63b420f80a4ac8466f2deffe73ed93ab760026532e039c3658409a997f4  openresty.tar.gz" | sha256sum -c - && \
    tar xzf openresty.tar.gz --strip-components=2 openresty-1.31.8.1/bundle/nginx-1.31.8 && \
    curl -fsSL --retry 3 https://codeload.github.com/google/ngx_brotli/tar.gz/53e0fb55f250f48fe80c0ddbf6c0f7103cdbaae1 -o brotli.tar.gz && \
    echo "27a4352dae4ba4922f9f013f3f0d02359aceeef2701872efa42849c3ba05457a  brotli.tar.gz" | sha256sum -c - && \
    tar xzf brotli.tar.gz --strip-components=1 && \
    mkdir -p filter/deps/brotli && ln -s /usr filter/deps/brotli/c && \
    cd nginx-1.31.8 && ./configure --with-compat --add-dynamic-module=/build/filter && \
    make modules

FROM openresty
RUN apk update &&\
    apk add --no-cache supervisor logrotate ca-certificates &&\
    mkdir vector &&\
    curl -fsSL https://github.com/vectordotdev/vector/releases/download/v0.62.0/vector-0.62.0-x86_64-unknown-linux-musl.tar.gz -o /tmp/vector.tar.gz &&\
    echo "41fd728f007bbac1f5d12e9fcea569879d1fb8819f3b55f62c54173b3bc0a6f9  /tmp/vector.tar.gz" | sha256sum -c - &&\
    tar xzf /tmp/vector.tar.gz -C vector --strip-components=2 &&\
    mv vector/bin/vector /usr/local/bin/vector &&\
    rm -rf vector /tmp/vector.tar.gz &&\
    mkdir -p /var/vector/data
RUN curl -fsSL https://codeload.github.com/ledgetech/lua-resty-http/tar.gz/refs/tags/v0.18.0 -o /tmp/lua-resty-http.tar.gz && \
    echo "d84e87bfea7bc1b91c52a27c9464d1412823ce748fd13d3885308f21166f946b  /tmp/lua-resty-http.tar.gz" | sha256sum -c - && \
    mkdir -p /usr/local/openresty/site/lualib && \
    tar xzf /tmp/lua-resty-http.tar.gz --strip-components=2 -C /usr/local/openresty/site/lualib lua-resty-http-0.18.0/lib/resty && \
    rm /tmp/lua-resty-http.tar.gz
RUN if [ ! -f /etc/nginx/metrics_shared_dict.conf ]; then \
        awk '/^lua_shared_dict prometheus_metrics/ { print }' /etc/nginx/metrics.conf > /etc/nginx/metrics_shared_dict.conf; \
    fi && \
    if [ ! -f /etc/nginx/metrics_init.lua ]; then \
        awk 'BEGIN { in_block = 0 } /^init_worker_by_lua_block/ { in_block = 1; next } in_block && /^}/ { exit } in_block { sub(/^    /, ""); print }' /etc/nginx/metrics.conf > /etc/nginx/metrics_init.lua; \
    fi && \
    if [ ! -f /etc/nginx/metrics_log.lua ]; then \
        awk 'BEGIN { in_block = 0 } /^log_by_lua_block/ { in_block = 1; next } in_block && /^}/ { exit } in_block { sub(/^    /, ""); print }' /etc/nginx/metrics.conf > /etc/nginx/metrics_log.lua; \
    fi
COPY --from=brotli-build /build/LICENSE /usr/local/share/licenses/ngx_brotli/LICENSE
COPY --from=brotli-build /build/nginx-1.31.8/objs/ngx_http_brotli_filter_module.so /usr/local/openresty/nginx/modules/
RUN sed -i '1iload_module modules/ngx_http_brotli_filter_module.so;' /usr/local/openresty/nginx/conf/nginx.conf && nginx -t
COPY tenant-nginx/entrypoint.sh /srv/
COPY tenant-nginx/logrotate.conf /srv/
COPY tenant-nginx/logrotate.sh /srv/
COPY tenant-nginx/render_nginx_conf.py /srv/
COPY tenant-nginx/render_vector_config.py /srv/
COPY tenant-nginx/supervisord.conf /srv/
COPY tenant-nginx/vector.template.yaml /srv/
COPY lua/cache_ttl.lua lua/origin_balancer.lua lua/origin_health.lua lua/cwm_policy.lua /usr/local/openresty/lualib/
RUN chmod 0644 /usr/local/openresty/lualib/cache_ttl.lua /usr/local/openresty/lualib/origin_balancer.lua /usr/local/openresty/lualib/origin_health.lua /usr/local/openresty/lualib/cwm_policy.lua
ENTRYPOINT ["/srv/entrypoint.sh"]
