FROM ubuntu:22.04

ENV DEBIAN_FRONTEND=noninteractive \
    PYTHONUNBUFFERED=1 \
    BCFUZZER_WORKSPACE=/workspace \
    PYTHONPATH=/workspace/BCFuzzer

RUN apt-get update && apt-get install -y --no-install-recommends \
    python3 python3-pip python3-venv \
    git curl ca-certificates build-essential cmake lcov \
    openssl util-linux procps \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace/BCFuzzer
COPY requirements.txt /workspace/BCFuzzer/requirements.txt
RUN pip3 install --no-cache-dir -r /workspace/BCFuzzer/requirements.txt

COPY . /workspace/BCFuzzer

# Default command runs unit tests and regenerates paper tables/figures from archived results
CMD ["bash", "-lc", "python3 -m unittest discover -s bcfuzzer/tests -v && python3 scripts/regenerate_tables_and_figures.py --out-dir generated"]
