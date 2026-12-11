# OWASP image (nginx + ModSecurity + CRS) – nginx may open ports 80/443 as a regular user.
# Some systems (e.g. older NAS kernels) lack "ip_unprivileged_port_start", hence a file capability
# (only this one capability, nginx still does NOT run as root).
FROM owasp/modsecurity-crs:nginx-alpine
USER root
# HTTP/2 is on (every HTTPS server): refuse a base image whose nginx predates the fixes of 18 Nov 2026 for
# CVE-2026-123007 and CVE-2026-123633 (fixed in 1.30.7 stable, 1.31.9 mainline) – the build stops, deploy.sh keeps the
# running version
RUN v=$(nginx -v 2>&1 | sed -n 's#^nginx version: nginx/##p') \
 && echo "$v" | awk -F. '{ ok = $0 ~ /^[0-9]+[.][0-9]+[.][0-9]+$/ && ($1 > 1 || ($1 == 1 && ($2 > 31 || ($2 == 31 && $3 >= 9) || ($2 == 30 && $3 >= 7)))); exit !ok }' \
 || { echo "nginx '$v' in the base image lacks the HTTP/2 fixes (needs 1.30.7+ or 1.31.9+)" >&2; exit 1; }
RUN apk add --no-cache libcap \
 && setcap 'cap_net_bind_service=+ep' "$(command -v nginx)" \
 && apk del libcap
USER nginx
