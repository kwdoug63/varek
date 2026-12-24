# SPDX-License-Identifier: MIT
#
# VAREK v1.58: the door in front of VAREK on Google Cloud Run, for Gemini
# Enterprise (docs/install/gemini-enterprise.md, section 5; the design's D4 (a)).
# It is nginx with one configuration, door.conf.template: a plain reverse proxy
# to VAREK's host over the VPC. Google Cloud Run checks who is calling before a
# request reaches it. It holds no secret and decides nothing.
#
# Before the build, put VAREK's host's certificate here as varek-host.pem (the
# certificate only, never its key: the whole directory is uploaded). At
# deploy, set VAREK_ADDR to the host's private address and port; without it
# nginx doesn't start, and the deploy fails.
#
# nginx 1.30.6, as an ordinary user (uid 101), pinned by digest
FROM nginxinc/nginx-unprivileged:1.30-alpine@sha256:f5116ed4606f3eb015dd4a8e28cb9b351476dc0ad4bc6e9f93b19cec130cdf03
# Google Cloud Run sets PORT itself
ENV PORT=8080
COPY varek-host.pem /etc/nginx/varek-host.pem
COPY door.conf.template /etc/nginx/templates/default.conf.template
