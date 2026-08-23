# Home SOC Lab — detection-as-code tasks
WIN = detections/sigma/credential_access detections/sigma/persistence \
      detections/sigma/lateral_movement detections/sigma/execution \
      detections/sigma/discovery detections/sigma/defense_evasion

.PHONY: setup lint test convert bridge-demo clean

setup:            ## install detection tooling
	pip install -r requirements-dev.txt

lint:             ## validate Sigma rules against the ATT&CK taxonomy
	sigma check detections/sigma/

test:             ## run bridge + rule-schema unit tests
	pytest -q

convert:          ## regenerate Elastic + Sentinel rule outputs from Sigma
	sigma convert -t eql    -p ecs_windows $(WIN) > detections/elastic/windows_rules.eql
	sigma convert -t lucene -p ecs_windows $(WIN) > detections/elastic/windows_rules.lucene.txt
	sigma convert -t lucene -p ecs_zeek_beats detections/sigma/command_and_control/sliver_https_ja4.yml > detections/elastic/zeek_sliver_ja4.lucene.txt
	sigma convert -t kusto  $(WIN) > detections/sentinel/windows_rules.kql
	@: > detections/sentinel/defender_advanced_hunting.kql
	@for r in $$(find detections/sigma -name '*.yml' | sort); do \
	  q=$$(sigma convert -t kusto -p microsoft_365_defender "$$r" 2>/dev/null || true); \
	  if [ -n "$$q" ]; then \
	    t=$$(grep -m1 '^title:' "$$r" | sed 's/title: //'); \
	    { echo "// $$t"; echo "// source: $$r"; echo "$$q"; echo; } >> detections/sentinel/defender_advanced_hunting.kql; \
	  fi; \
	done
	@echo "converted → detections/elastic/ and detections/sentinel/"

bridge-demo:      ## show the bridge mapping a sample verdict to an ECS alert
	python bridge/demo.py

clean:
	rm -f ptls_bridge_state.json
