#!/bin/sh
# HTTP 200 and a writable audit log. Run as the broker user for a 0660 socket;
# the container does not need CAP_DAC_OVERRIDE for the probe.
set -eu
if [ "$(id -u)" -eq 0 ]; then
	exec setpriv \
		--reuid=aac-broker \
		--regid=aac-broker \
		--clear-groups \
		--inh-caps=-all \
		--bounding-set=-all \
		--no-new-privs \
		-- /usr/local/bin/aac-broker healthcheck
fi
exec /usr/local/bin/aac-broker healthcheck
