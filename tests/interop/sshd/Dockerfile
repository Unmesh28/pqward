# Alpine 3.24 with its packaged OpenSSH server, as an independent SSH implementation.
FROM alpine@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache openssh-server && ssh-keygen -A
# Nobody logs in: the scan reads the server's offer before authentication.
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e"]
