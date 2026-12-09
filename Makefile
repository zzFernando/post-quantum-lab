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

NETWORK_OUT ?= results/network
SESSION ?= 1
NETWORK_ARGS ?=
NETWORK_ANALYZE_ARGS ?=

.PHONY: network network-analyze
network: .build/tls
	$(RUN) -m pqlab.network --out "$(NETWORK_OUT)" --session "$(SESSION)" $(NETWORK_ARGS)

network-analyze:
	$(RUN) -m pqlab.network_analyze "$(NETWORK_OUT)" $(NETWORK_ANALYZE_ARGS)

PRIMITIVE_OUT ?= results/primitives
PRIMITIVE_ARGS ?=

.PHONY: primitives primitives-analyze
.build/primitives: benchmarks/primitives.c
	mkdir -p .build
	$(CC) $(CPPFLAGS) $(CFLAGS) -O2 -Wall -Wextra -std=c11 $< $(LDFLAGS) $(OPENSSL_LIBS) -o $@

primitives: .build/primitives
	$(RUN) -m pqlab.primitives collect "$(PRIMITIVE_OUT)" $(PRIMITIVE_ARGS)

primitives-analyze:
	$(RUN) -m pqlab.primitives analyze "$(PRIMITIVE_OUT)"

SIGNATURE_OUT ?= results/signatures
SIGNATURE_ARGS ?= --runs 6 --samples 20 --warmup 3

.PHONY: signatures signatures-analyze
.build/signatures: benchmarks/signatures.c
	mkdir -p .build
	$(CC) $(CPPFLAGS) $(CFLAGS) -O2 -Wall -Wextra -std=c11 $< $(LDFLAGS) $(OPENSSL_LIBS) -o $@

signatures: .build/signatures
	$(RUN) -m pqlab.primitives collect "$(SIGNATURE_OUT)" --suite signatures $(SIGNATURE_ARGS)

signatures-analyze:
	$(RUN) -m pqlab.primitives analyze "$(SIGNATURE_OUT)"
