# Permanent regression fixture for REG-022/REG-024 (Phase A checksum case):
# `ADD --checksum` is Docker-verified digest integrity. hadolint's parser does
# not know the flag (DL1000 "invalid flag") and checkov suggests ADD→COPY
# (CKV_DOCKER_4) — a rewrite that would SILENTLY DROP the verification because
# COPY has no --checksum. The engine must assess both as parser-compatibility
# limitations (review, preserve the checksum), never as mandatory fixes.
FROM alpine:3.20
ADD --checksum=sha256:68f86e1f807f35847b9453a7049b3d59375c4eef441a4afffc215a24c843a409 https://example.com/upstream.tar.gz /tmp/upstream.tar.gz
RUN tar -xzf /tmp/upstream.tar.gz --strip-components=1 && rm /tmp/upstream.tar.gz
COPY ./app /app
