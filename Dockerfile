FROM debian:bookworm-slim AS build
RUN apt-get update && apt-get install -y --no-install-recommends build-essential clang libpq-dev libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Makefile ./
COPY include/ include/
COPY src/ src/
COPY third_party/ third_party/
RUN make

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends libpq5 libssl3 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=build /src/netaudit .
COPY frontend/ frontend/
COPY sql/queries/ sql/queries/
USER 65534:65534
ENV NETAUDIT_BIND=0.0.0.0
EXPOSE 8080
CMD ["./netaudit"]
