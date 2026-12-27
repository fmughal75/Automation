FROM python:3.12-slim
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libnetfilter-queue-dev libnfnetlink-dev nftables iproute2 iputils-ping conntrack conntrackd tcpdump \
 && pip install --no-cache-dir NetfilterQueue pyyaml && rm -rf /var/lib/apt/lists/*
COPY aqua_rules.py aqua_agent.py fw_guard.py radius_client.py sgt.py aqua.nft aqua_match_cpu.c /app/
RUN gcc -O3 -march=x86-64-v2 -shared -fPIC -o /app/libaquamatch_cpu.so /app/aqua_match_cpu.c
WORKDIR /app
CMD ["python3", "/app/aqua_agent.py"]
