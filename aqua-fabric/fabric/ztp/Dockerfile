FROM alpine:3.20
RUN apk add --no-cache dnsmasq python3
COPY ztp_server.py entry.sh /app/
RUN chmod 755 /app/entry.sh && mkdir -p /leases
EXPOSE 67/udp 8443
CMD ["/app/entry.sh"]
