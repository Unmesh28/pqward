# Alpine 3.24 with OpenSSL 3.5
FROM alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
# curl is used by run.sh as an independent HTTPS client against the proxy.
RUN apk add --no-cache openssl curl
# Accepts only the P-256 hybrid, to prove a scan recognises more than the common group.
ENTRYPOINT ["openssl", "s_server", "-accept", "443", "-www", \
            "-cert", "/certs/cert.pem", "-key", "/certs/key.pem", \
            "-groups", "SecP256r1MLKEM768"]
