# The default target. Planted divergences, the xz fixtures, the clean corpus,
# the cache's refusal paths, and one live sdist against its git tag. Only the
# last needs the network, and only on a cold cache.
test:
	@python3 t/test_srcdiff.py

# Live audit against a real PyPI package. Needs network on a cold cache.
audit:
	@python3 srcdiff.py audit $(PKG) $(VER)

# clean keeps cache/, which holds the downloaded sdist and git tag the live
# pair compares. Throwing those away means re-fetching 1.9MB and a suite that
# cannot run offline at all, which is the opposite of what the cache is for.
# distclean takes them.
clean:
	rm -rf __pycache__ t/__pycache__
	@echo "clean: kept cache/ (downloaded archives, 1.9MB; distclean removes it)"

distclean: clean
	rm -rf cache

.PHONY: test audit clean distclean
