# Built by GoReleaser from the release binary. Mount the key and certificate
# at /etc/pqtsa (see the README).
FROM scratch
COPY pqtsa /pqtsa
USER 65532:65532
EXPOSE 3161
ENTRYPOINT ["/pqtsa"]
CMD ["serve", "-key", "/etc/pqtsa/tsa.key", "-cert", "/etc/pqtsa/tsa.pem"]
