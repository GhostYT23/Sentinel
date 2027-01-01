# The allowlist in .dockerignore limits this layer to the Linux binary,
# dashboard build and license. No build toolchain or keys enter the image.
FROM scratch
COPY --chown=65532:65532 . /
USER 65532:65532
ENTRYPOINT ["/bin/sentinel", "-static", "/frontend/dist"]
