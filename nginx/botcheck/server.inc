# Bot check, server context – copied to /etc/nginx/conf.d/cordon-botcheck-server.inc by entrypoint/90-cordon.sh and included
# by every site whose bot check is on (after the site set $cordon_bot_site, _mode, _ttl, _uar and _skip).
# The answers come from named locations: they are entered without running these server-level checks again.
error_page 418 = @cordon_bot_page;
error_page 419 = @cordon_bot_deny;
if ($cordon_bot_act = c) { return 418; }
if ($cordon_bot_act = d) { return 419; }

# the browser posts its solution here and gets the cookie
location = /__cordon-check {
    auth_request off;
    modsecurity off;
    limit_req zone=cordon_general burst=20 nodelay;
    client_max_body_size 1k;
    include /etc/nginx/cordon/headers.conf;
    add_header X-Frame-Options "DENY" always;
    add_header Cache-Control "no-store" always;
    js_content cordon_bot.verify;
}
location @cordon_bot_page {
    auth_request off;
    modsecurity off;
    limit_req zone=cordon_general burst=20 nodelay;
    include /etc/nginx/cordon/headers.conf;
    add_header X-Frame-Options "DENY" always;
    add_header Content-Security-Policy "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'" always;
    add_header Cache-Control "no-store" always;
    js_content cordon_bot.page;
}
location @cordon_bot_deny {
    auth_request off;
    modsecurity off;
    limit_req zone=cordon_general burst=20 nodelay;
    include /etc/nginx/cordon/headers.conf;
    add_header X-Frame-Options "DENY" always;
    add_header Cache-Control "no-store" always;
    js_content cordon_bot.deny;
}
