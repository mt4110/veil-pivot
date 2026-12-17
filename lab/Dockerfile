# Build context must contain only the separately verified static Linux worker.
FROM scratch
COPY pivot-worker /pivot-worker
USER 65532:65532
ENTRYPOINT ["/pivot-worker"]
