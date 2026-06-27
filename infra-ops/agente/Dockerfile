# Agente self-hosted de Azure Pipelines (Linux) para El Juez Seguro.
#
# Provee la capacidad de ejecución del CI sin depender de los agentes hospedados
# de Microsoft (mientras llega el parallelism grant). El pipeline instala por su
# cuenta Go/Node/Rust (tareas GoTool/NodeTool + rustup), así que aquí solo van las
# dependencias base que esos pasos necesitan: shell, curl/git, jq, ICU (runtime
# del agente .NET) y un toolchain C mínimo para `cargo install cargo-audit`.
FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates curl git jq tar gzip unzip \
        libicu70 \
        build-essential pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /azp
COPY start.sh .
RUN chmod +x start.sh

# No correr el agente como root salvo que se indique; el script lo respeta.
ENTRYPOINT ["./start.sh"]
