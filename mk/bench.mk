# bench-smoke is a quick run that writes to results/smoke/
BENCH_N ?= 500
BENCH_RTTS ?= 0 20 100

# The server sends the first flight, so its route to the client sets the initial
# window that matters. That route is the lab subnet's route, not the default route.
define server-initcwnd
$(EXEC) nginx ip route show dev eth0 scope link \
  | awk '{ for (i = 1; i < NF; i++) if ($$i == "initcwnd") v = $$(i + 1) } END { print "server_initcwnd," (v ? v : 10) }'
endef

.PHONY: bench bench-smoke analyze

bench:
	$(EXEC) client env N=$(BENCH_N) RTTS="$(BENCH_RTTS)" bash /lab/bench/run.sh
	$(server-initcwnd) >> results/network.csv
	$(MAKE) analyze

bench-smoke:
	$(EXEC) client env N=10 RTTS="0 20" SPEED_SECONDS=1 \
	  RESULTS_DIR=/lab/results/smoke CAPTURES_DIR=/lab/captures/smoke bash /lab/bench/run.sh
	$(server-initcwnd) >> results/smoke/network.csv
	$(EXEC) client env MPLCONFIGDIR=/tmp/mpl python3 /lab/bench/analyze.py /lab/results/smoke

analyze:
	$(EXEC) client env MPLCONFIGDIR=/tmp/mpl python3 /lab/bench/analyze.py /lab/results
