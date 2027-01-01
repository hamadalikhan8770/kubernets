# AWS Emulator (local development ONLY — never production).
#
# Built exactly as documented in the AWS Emulator user guide,
# "Getting started with Docker": upstream publishes no prebuilt
# image, so this installs the Linux RPM package (LTS/latest) onto
# Amazon Linux 2023 minimal. Building this image needs internet
# access once (base image + RPM download); there is no AWS account
# and no AWS service fee for running the emulator itself.
#
# The emulator serves HTTPS (self-signed) on port 9297 inside the
# container. EMULATOR_BIND_ADDRESS=0.0.0.0 lets Docker forward the
# port; compose.local.yml publishes it on 127.0.0.1 only.
# Telemetry is off by default in this local setup (both the env
# var and the -t off flag), per the emulator's telemetry opt-out.
#
# Known fidelity limitation that matters here: Cognito
# PreTokenGeneration V2_0 trigger responses are currently dropped
# by the emulator (aws/aws-emulator issue #324), so custom claims
# are NOT applied to tokens issued locally. See
# docs/local-development.md ("AWS Emulator limitations").
FROM public.ecr.aws/amazonlinux/amazonlinux:2023-minimal
RUN curl -fsSL "https://downloads.aws.com/aws-emulator/packages/aws-emulator/LTS/latest/aws-emulator-$(uname -m).rpm" \
         -o /tmp/aws-emulator.rpm \
       && rpm -i /tmp/aws-emulator.rpm && rm /tmp/aws-emulator.rpm \
       && mkdir -p /home/emulator && chown 1000 /home/emulator
USER 1000
ENV HOME=/home/emulator EMULATOR_BIND_ADDRESS=0.0.0.0 EMULATOR_TELEMETRY=off
ENTRYPOINT ["aws-emulator"]
CMD ["-p", "9297", "-t", "off"]
