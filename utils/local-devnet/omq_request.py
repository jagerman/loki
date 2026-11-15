#!/usr/bin/python3
# Makes one OxenMQ request and prints the reply's parts as a JSON list of strings.  Run with a python
# that has the oxenmq module (the system's; the devnet's virtualenv doesn't have it):
#
#     omq_request.py curve://IP:PORT/X25519_PUBKEY_HEX ENDPOINT [DATA_HEX...]
#
# Each DATA_HEX is one data part of the request, in hex.

import json
import sys
from datetime import timedelta

import oxenmq

omq = oxenmq.OxenMQ()
omq.start()
conn = omq.connect_remote(oxenmq.Address(sys.argv[1]), timeout=timedelta(seconds=10))
reply = omq.request_future(conn, sys.argv[2], *[bytes.fromhex(d) for d in sys.argv[3:]]).get()
print(json.dumps([part.decode('utf-8', 'backslashreplace') for part in reply]))
