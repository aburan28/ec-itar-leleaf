.PHONY: test vectors

test:
	python3 -m unittest discover -s tests -v

vectors:
	python3 scripts/gen_vectors.py
	python3 scripts/gen_anchor_vectors.py
	python3 scripts/gen_weierstrass_anchor_vectors.py
