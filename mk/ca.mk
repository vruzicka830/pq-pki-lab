.PHONY: pki lifecycle-test nginx-check

pki: up
	./ca/make-pki.sh

lifecycle-test:
	./ca/lifecycle-test.sh mldsa-a

nginx-check:
	./ca/nginx-check.sh
