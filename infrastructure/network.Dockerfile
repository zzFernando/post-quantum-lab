ARG BASE=pqlab
FROM ${BASE}
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ethtool iperf3 iproute2 iputils-ping procps tcpdump \
    && rm -rf /var/lib/apt/lists/* \
    && dpkg-query -W > /usr/local/share/pqlab-system-packages.tsv
