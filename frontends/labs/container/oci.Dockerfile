# Run the official console and one emulator as sibling processes, without Docker.
# Cloudflare Containers currently run linux/amd64. Both upstream inputs are pinned.
ARG EMULATOR_IMAGE=docker.io/floci/floci-oci@sha256:98ba24585a582ed0b1f482aa4ac11fcd65f39effec51c3ada8a3182b30bcad3b
FROM docker.io/floci/floci-ui@sha256:3a1b06ec5c8b03f8f2d4f24db9808487ca48fd53734c77194f05d6287d9bce2a AS console
FROM ${EMULATOR_IMAGE}
USER root
COPY --from=console /app/server /opt/floci-ui/server
COPY --from=console /app/public /opt/floci-ui/public
COPY --from=console /lib/ld-musl-x86_64.so.1 /opt/floci-ui/runtime/ld-musl-x86_64.so.1
COPY --from=console /usr/lib/libstdc++.so.6 /opt/floci-ui/runtime/libstdc++.so.6
COPY --from=console /usr/lib/libgcc_s.so.1 /opt/floci-ui/runtime/libgcc_s.so.1
RUN ln -s ld-musl-x86_64.so.1 /opt/floci-ui/runtime/libc.musl-x86_64.so.1
COPY floci-ui.LICENSE /opt/floci-ui/LICENSE
COPY launch.sh /opt/floci-ui/launch.sh
RUN chmod 755 /opt/floci-ui/launch.sh && mkdir -p /tmp/basyrix && chown -R 10001:10001 /opt/floci-ui /tmp/basyrix
ENV HOME=/tmp/basyrix
USER 10001:10001
EXPOSE 4500
ENTRYPOINT ["/opt/floci-ui/launch.sh"]
# Preserve the emulator command explicitly; replacing ENTRYPOINT clears inherited CMD.
CMD ["/app/application", "-Dquarkus.http.host=0.0.0.0", "-Dfloci.security.allow-unsafe-network-exposure=true"]
