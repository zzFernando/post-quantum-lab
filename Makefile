UV ?= uv
OUT ?= results/local
CONFIG ?= configs/default.toml
CC ?= cc
OPENSSL_LIBS ?= -lssl -lcrypto
RUN = PYTHONPATH=src $(UV) run --locked python

.PHONY: setup test benchmark analyze
setup: .build/tls
	$(UV) sync --locked

.build/tls: benchmarks/tls.c
	mkdir -p .build
	$(CC) $(CPPFLAGS) $(CFLAGS) -O2 -Wall -Wextra -std=c11 $< $(LDFLAGS) $(OPENSSL_LIBS) -o $@

test: .build/tls
	$(RUN) -m unittest discover -s tests -v

benchmark: .build/tls
	$(RUN) -m pqlab.benchmark --config "$(CONFIG)" --out "$(OUT)" $(BENCH_ARGS)

analyze:
	$(RUN) -m pqlab.analyze "$(OUT)"
