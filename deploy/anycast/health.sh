#!/bin/sh
# Withdraws the anycast route when the node stops being ready, so that traffic
# moves to other sites. Run as a service next to BIRD.
set -u
ready_url=${READY_URL:-http://127.0.0.1:9902/readyz}
state=unknown
bad=0
good=0
while :; do
	if curl -fsS --max-time 2 "$ready_url" >/dev/null 2>&1; then
		good=$((good + 1)); bad=0
	else
		bad=$((bad + 1)); good=0
	fi
	if [ "$bad" -ge 3 ] && [ "$state" != down ]; then
		birdc disable anycast >/dev/null && state=down && echo "route withdrawn"
	elif [ "$good" -ge 5 ] && [ "$state" != up ]; then
		birdc enable anycast >/dev/null && state=up && echo "route announced"
	fi
	sleep 2
done
