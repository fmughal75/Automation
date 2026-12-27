# The lab's own AVD image plus ruamel.yaml, which edits YAML and keeps the comments.
ARG BASE=lab-avd:5.7.2
FROM ${BASE}
USER root
RUN pip install --no-cache-dir "ruamel.yaml>=0.18,<0.20" "pyyaml"
