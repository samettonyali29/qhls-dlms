#!/bin/sh
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Samet Tonyalı
# Build the Q-HLS Java reference and regenerate the test vectors. Needs JDK 25 (ML-KEM, JEP 496); no other dependency.
set -e
cd "$(dirname "$0")"
rm -rf out
javac -Xlint:all,-serial -d out src/qhls/*.java
java -cp out qhls.Vectors ../../spec/vectors
