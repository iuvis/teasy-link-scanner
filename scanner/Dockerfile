FROM rust:1-slim-bookworm AS build
WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
COPY --from=build /src/target/release/scanner /usr/local/bin/scanner
COPY catalog.json /app/catalog.json
ENV CATALOG_PATH=/app/catalog.json
ENV DB_PATH=/data/scanner.db
RUN mkdir /data
EXPOSE 8080
ENTRYPOINT ["scanner"]
CMD ["serve"]
