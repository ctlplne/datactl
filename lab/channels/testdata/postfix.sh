#!/bin/sh
# Starts Postfix with the datactl gateway as a content filter, as in
# docs/operators/channels/mail.md. @FILTER@ and @RELAY@ are host:port pairs.
set -e
HOSTIP=$(getent ahostsv4 host.docker.internal | awk '{print $1; exit}')
postconf -e "myhostname=mail.corp.example" "inet_interfaces=all" "inet_protocols=ipv4" "mynetworks=0.0.0.0/0" \
  "content_filter=smtp:[$HOSTIP]:@FILTER_PORT@" "smtp_tls_security_level=none" "smtp_host_lookup=native" \
  "relayhost=[$HOSTIP]:@RELAY_PORT@" "smtp_destination_concurrency_limit=1" "bounce_size_limit=2000" \
  "maillog_file=/dev/stdout" "smtpd_recipient_restrictions=permit"
cat >> /etc/postfix/master.cf <<'MC'
0.0.0.0:10026 inet n - n - - smtpd
  -o content_filter=
  -o smtpd_recipient_restrictions=permit
  -o mynetworks=0.0.0.0/0
  -o smtpd_tls_security_level=none
MC
exec postfix start-fg
