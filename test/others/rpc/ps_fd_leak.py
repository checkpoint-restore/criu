#!/usr/bin/python3
# Check that failed PAGE_SERVER requests do not leak fds in criu swrk

import argparse
import os
import socket
import sys

import rpc_pb2 as rpc

from setup_swrk import setup_swrk

parser = argparse.ArgumentParser(
    description="Check for fd leaks on failed PAGE_SERVER requests")
parser.add_argument('dir',
                    type=str,
                    help="Directory where CRIU images should be placed")

args = vars(parser.parse_args())
log_file = 'ps-fd-leak.log'


def print_log_file():
    log_path = os.path.join(args['dir'], log_file)
    if not os.path.isfile(log_path):
        print('Log file %s not found' % log_path)
        return
    print("\n--- Begin log file: %s ---" % log_path)
    with open(log_path, 'r') as f:
        print(f.read())
    print("--- End log file ---\n")


def do_rpc(s, req):
    s.send(req.SerializeToString())
    return rpc.criu_resp.FromString(s.recv(1024))


# Keep a port busy, so that the page server fails to start
busy = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
busy.bind(('127.0.0.1', 0))
busy.listen(1)
port = busy.getsockname()[1]

swrk, s = setup_swrk()
imgs_fd = os.open(args['dir'], os.O_DIRECTORY)

nr_fds = []
failed = False
for _ in range(5):
    req = rpc.criu_req()
    req.type = rpc.PAGE_SERVER
    req.keep_open = True
    req.opts.images_dir_fd = imgs_fd
    req.opts.log_level = 4
    req.opts.log_file = log_file
    req.opts.ps.address = '127.0.0.1'
    req.opts.ps.port = port

    resp = do_rpc(s, req)
    if (resp.type != rpc.PAGE_SERVER or resp.success or
            "Can't bind page server" not in resp.cr_errmsg):
        print('FAIL: Expected a page server bind error, got %s' % resp)
        if resp.success:
            # The page server exits when its first connection is closed
            busy.close()
            try:
                socket.create_connection(('127.0.0.1', resp.ps.port or port),
                                         timeout=5).close()
            except OSError as e:
                print('Could not stop the page server: %s' % e)
        print_log_file()
        failed = True
        break

    nr_fds.append(len(os.listdir('/proc/%d/fd' % swrk.pid)))

# End the keep_open session after the last fd count so swrk can exit cleanly.
resp = do_rpc(s, rpc.criu_req(type=rpc.VERSION))
s.close()
status = swrk.wait()
busy.close()
os.close(imgs_fd)

if resp.type != rpc.VERSION or not resp.success:
    print('FAIL: Unexpected VERSION response: %s' % resp)
    failed = True
if status:
    print('FAIL: criu swrk exited with status %d' % status)
    failed = True
if failed:
    sys.exit(1)

print('Open fds in criu swrk after each request: %s' % nr_fds)
if len(set(nr_fds)) != 1:
    print('FAIL: criu swrk leaks fds on failed PAGE_SERVER requests')
    print_log_file()
    sys.exit(1)

print('Success')
