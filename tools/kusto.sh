#!/bin/sh
# Starts Microsoft's Kusto emulator for tools/kql_test.py, unless one is running.
# The image is for development and testing. Running it accepts Microsoft's terms.
set -eu
image='mcr.microsoft.com/azuredataexplorer/kustainer-linux@sha256:ad3b72e99909c24ee9399ab7b5735ae745b65d7cb5d6498bd0597a15e6b2b522'
ready() {
  curl -s --noproxy '*' -m 5 -o /dev/null -f -H 'Content-Type: application/json' \
    -d '{"csl":".show version","db":"NetDefaultDB"}' http://127.0.0.1:8080/v1/rest/mgmt
}
ready && exit 0
docker run -d --rm --name huntdeck-kusto -e ACCEPT_EULA=Y -m 6G -p 127.0.0.1:8080:8080 "$image" > /dev/null
for _ in $(seq 1 60); do ready && exit 0; sleep 2; done
echo 'the Kusto emulator did not start' >&2
exit 1
