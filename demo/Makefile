# Démonstration FortiAudit en une commande : `make demo`
# Audite les 4 configurations d'exemple et génère la documentation de
# démonstration dans demo/docs/. Fonctionne depuis n'importe quel
# dossier : les chemins sont calculés à partir de ce Makefile.
ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)

.PHONY: demo audit doc

demo: audit doc

audit:
	@echo "== good.conf (attendue : 100 %) =="
	fortiaudit audit --rules $(ROOT)/rules/fortiaudit.yml $(ROOT)/tests/fixtures/good.conf
	@echo "== bad.conf (attendue : 0 %) =="
	fortiaudit audit --rules $(ROOT)/rules/fortiaudit.yml $(ROOT)/tests/fixtures/bad.conf
	@echo "== rich.conf (attendue : 51,7 %) =="
	fortiaudit audit --rules $(ROOT)/rules/fortiaudit.yml $(ROOT)/tests/fixtures/rich.conf
	@echo "== demo.conf (attendue : 92,2 %) =="
	fortiaudit audit --rules $(ROOT)/rules/fortiaudit.yml $(ROOT)/tests/fixtures/demo.conf

doc:
	@echo "== Documentation de démonstration =="
	fortiaudit doc --rules $(ROOT)/rules/fortiaudit.yml $(ROOT)/tests/fixtures/demo.conf --out $(ROOT)/demo/docs
	@echo "Documentation écrite dans demo/docs/ (doc.md et doc.html)"
