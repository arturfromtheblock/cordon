# OWASP image (nginx + ModSecurity + CRS) – nginx may open ports 80/443 as a regular user.
# Some systems (e.g. older NAS kernels) lack "ip_unprivileged_port_start", hence a file capability
# (only this one capability, nginx still does NOT run as root).
# deploy.sh passes the exact image (…@sha256:…) whose signature it has checked (verify-image.sh)
ARG BASE_IMAGE=owasp/modsecurity-crs:nginx-alpine
FROM ${BASE_IMAGE}
USER root
# Refuse a base image whose nginx predates the security fixes of 9 Dec 2026 (fixed in 1.30.9 stable, 1.31.11 mainline;
# they include the HTTP/2 fixes of 1.30.7 / 1.31.9) – the build stops, deploy.sh keeps the running version
RUN v=$(nginx -v 2>&1 | sed -n 's#^nginx version: nginx/##p') \
 && echo "$v" | awk -F. '{ ok = $0 ~ /^[0-9]+[.][0-9]+[.][0-9]+$/ && ($1 > 1 || ($1 == 1 && ($2 > 31 || ($2 == 31 && $3 >= 11) || ($2 == 30 && $3 >= 9)))); exit !ok }' \
 || { echo "nginx '$v' in the base image lacks security fixes (needs 1.30.9+ or 1.31.11+)" >&2; exit 1; }
RUN apk add --no-cache libcap \
 && setcap 'cap_net_bind_service=+ep' "$(command -v nginx)" \
 && apk del libcap
USER nginx
