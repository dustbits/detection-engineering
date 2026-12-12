PY ?= python3
# number_as_string: Entra ResultType is a string column, so '50126' is correct
SIGMA_CHECK = sigma check --fail-on-issues -x number_as_string

.PHONY: install check lint validate test coverage convert new

install:
	$(PY) -m pip install -r requirements.txt

## Everything CI runs
check: lint validate test coverage convert

lint:
	$(SIGMA_CHECK) detections/

validate:
	$(PY) -m tools.validate

test:
	$(PY) -m pytest -q

coverage:
	$(PY) -m tools.coverage --check

convert:
	$(PY) -m tools.convert

## make new CATEGORY=identity NAME=entra_conditional_access_policy_changed
new:
	$(PY) -m tools.new_detection $(CATEGORY) $(NAME)
