# Minimal test-fixture image for supply-chain artifact discovery tests.
# Built and published by .github/workflows/testdata-images.yml.
#
# FROM scratch with a single static text file: no binaries and no packages,
# so vulnerability scanners find nothing and the image builds identically
# on every platform without emulation. VARIANT selects the file so each
# published variant gets a distinct digest.
FROM scratch
ARG VARIANT
COPY variants/${VARIANT}.txt /fixture.txt
