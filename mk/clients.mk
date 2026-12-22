CLIENTS_RUN := $(shell date +%Y%m%d%H%M%S)

.PHONY: clients clients-container clients-host

clients: clients-container clients-host
	$(DC) logs --no-log-prefix nginx > captures/clients/nginx.log
	python3 clients/merge.py --dir captures/clients --nginx-log captures/clients/nginx.log \
		--out results/clients.csv --offers-out results/client-offers.csv

clients-container:
	mkdir -p captures/clients
	$(EXEC) -e RUN=$(CLIENTS_RUN) client bash /lab/clients/run-container.sh

clients-host:
	mkdir -p captures/clients
	RUN=$(CLIENTS_RUN) bash clients/run-host.sh
