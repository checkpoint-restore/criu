#!/usr/bin/python3
# Test criu errno

import errno
import fcntl
import os
import signal
import socket
import subprocess
import termios
import rpc_pb2 as rpc
import argparse
from setup_swrk import setup_swrk

parser = argparse.ArgumentParser(description="Test errno reported by CRIU RPC")
parser.add_argument('socket', type=str, help="CRIU service socket")
parser.add_argument('dir',
                    type=str,
                    help="Directory where CRIU images should be placed")

args = vars(parser.parse_args())


# Prepare dir for images
class test:
    def __init__(self):
        self.imgs_fd = os.open(args['dir'], os.O_DIRECTORY)
        self.s = -1
        self._MAX_MSG_SIZE = 1024

    def connect(self):
        self.s = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        self.s.connect(args['socket'])

    def get_base_req(self):
        req = rpc.criu_req()
        req.opts.log_level = 4
        req.opts.images_dir_fd = self.imgs_fd
        return req

    def send_req(self, req):
        self.connect()
        self.s.send(req.SerializeToString())

    def recv_resp(self):
        resp = rpc.criu_resp()
        resp.ParseFromString(self.s.recv(self._MAX_MSG_SIZE))
        return resp

    def check_resp(self, resp, typ, err, errmsg = None):
        if resp.type != typ:
            raise Exception('Unexpected response type ' + str(resp.type))

        if resp.success:
            raise Exception('Unexpected success = True')

        if err and resp.cr_errno != err:
            raise Exception('Unexpected cr_errno ' + str(resp.cr_errno))

        if errmsg and errmsg not in str(resp.cr_errmsg):
            raise Exception('Unexpected cr_msg \'' + str(resp.cr_errmsg) + '\'')

    def no_process(self):
        print('Try to dump unexisting process')
        # Get pid of non-existing process.
        # Suppose max_pid is not taken by any process.
        with open("/proc/sys/kernel/pid_max", "r") as f:
            pid = int(f.readline())
            try:
                os.kill(pid, 0)
            except OSError:
                pass
            else:
                raise Exception('max pid is taken')

        # Ask criu to dump non-existing process.
        req = self.get_base_req()
        req.type = rpc.DUMP
        req.opts.pid = pid
        req.opts.network_lock = rpc.SKIP

        self.send_req(req)
        resp = self.recv_resp()

        self.check_resp(resp, rpc.DUMP, errno.ESRCH)

        print('Success')

    def process_exists(self):
        print(
            'Try to restore process which pid is already taken by other process'
        )

        # Perform self-dump
        req = self.get_base_req()
        req.type = rpc.DUMP
        req.opts.leave_running = True
        req.opts.network_lock = rpc.SKIP

        self.send_req(req)
        resp = self.recv_resp()

        if resp.success != True:
            raise Exception('Self-dump failed')

        # Ask to restore process from images of ourselves
        req = self.get_base_req()
        req.type = rpc.RESTORE

        self.send_req(req)
        resp = self.recv_resp()

        self.check_resp(resp, rpc.RESTORE, errno.EEXIST)

        print('Success')

    def bad_options(self):
        print('Try to send criu invalid opts')

        # Subdirs are not allowed in log_file
        req = self.get_base_req()
        req.type = rpc.DUMP
        req.opts.log_file = "../file.log"

        self.send_req(req)
        resp = self.recv_resp()

        self.check_resp(resp, rpc.DUMP, errno.EBADRQC)

        print('Success')

    def dump_shell_job(self, stdin, errmsg):
        req = self.get_base_req()
        req.type = rpc.DUMP
        req.opts.network_lock = rpc.SKIP

        with subprocess.Popen(["sleep", "600"], stdin=stdin,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as job:
            try:
                req.opts.pid = job.pid
                self.send_req(req)
                resp = self.recv_resp()
                self.check_resp(resp, rpc.DUMP, errno.ENOTTY, errmsg)
            finally:
                job.kill()

    def shell_jobs(self):
        print('Try to dump a shell job without a terminal')
        self.dump_shell_job(subprocess.DEVNULL, 'is not a session leader')

        print('Try to dump a shell job attached to its terminal')
        # run.sh starts us with setsid. Give this session a controlling
        # terminal and ignore the hangup when we close the controller.
        previous = signal.signal(signal.SIGHUP, signal.SIG_IGN)
        try:
            controller, terminal = os.openpty()
            with os.fdopen(controller, 'rb'), os.fdopen(terminal, 'rb') as tty:
                fcntl.ioctl(tty, termios.TIOCSCTTY, 0)
                self.dump_shell_job(tty, 'Found dangling tty')
        finally:
            signal.signal(signal.SIGHUP, previous)

        print('Success')

    def bad_request(self):
        print('Try to send criu invalid request type')

        req = self.get_base_req()
        req.type = rpc.NOTIFY

        self.send_req(req)
        resp = self.recv_resp()

        self.check_resp(resp, rpc.EMPTY, None)

        print('Success')

    def child_first_err(self):
        print('Receive correct first error message')

        req = self.get_base_req()
        req.type = rpc.CHECK
        # Log file must not have subdirectory
        req.opts.log_file = "/foo/bar.log"

        self.send_req(req)
        resp = self.recv_resp()

        self.check_resp(resp, rpc.CHECK, None, "No subdirs are allowed in log_file name")

        print('Success')

    def swrk_first_err(self):
        print('Receive first error message from criu swrk')

        # swrk reports this error before its log is initialized
        swrk, s = setup_swrk()
        req = self.get_base_req()
        req.type = rpc.DUMP
        req.opts.log_file = "../file.log"

        s.send(req.SerializeToString())
        resp = rpc.criu_resp()
        resp.ParseFromString(s.recv(self._MAX_MSG_SIZE))
        s.close()
        swrk.wait()

        self.check_resp(resp, rpc.DUMP, errno.EBADRQC, "No subdirs are allowed in log_file name")

        print('Success')

    def bad_keep_open(self):
        print('Try to send a DUMP request with keep_open')

        # keep_open is not allowed for DUMP, criu has to answer
        # with an error instead of closing the connection
        req = self.get_base_req()
        req.type = rpc.DUMP
        req.keep_open = True

        self.send_req(req)
        resp = self.recv_resp()

        self.check_resp(resp, rpc.EMPTY, None, "Bad keep_open req")

        print('Success')

    def bad_ps_port(self):
        print('Try to send page server ports out of range')

        for port in (-1, 65536):
            req = self.get_base_req()
            req.type = rpc.DUMP
            req.opts.ps.port = port

            self.send_req(req)
            resp = self.recv_resp()

            self.check_resp(resp, rpc.DUMP, errno.EBADRQC, "Invalid page server port")

        print('Success')

    def keep_open_first_err(self):
        print('Receive each request\'s own error on a keep_open connection')

        # A failed CPUINFO request keeps the connection open
        self.connect()

        req = self.get_base_req()
        req.type = rpc.CPUINFO_CHECK
        req.keep_open = True
        req.opts.images_dir_fd = -1
        self.s.send(req.SerializeToString())
        resp = self.recv_resp()
        if resp.success:
            raise Exception('Unexpected success = True')

        req.opts.images_dir_fd = self.imgs_fd
        req.opts.log_file = "../cpuinfo.log"
        self.s.send(req.SerializeToString())
        resp = self.recv_resp()
        self.s.close()

        self.check_resp(resp, rpc.CPUINFO_CHECK, None,
                        "No subdirs are allowed in log_file name")

        print('Success')

    def run(self):
        self.no_process()
        self.process_exists()
        self.bad_options()
        self.shell_jobs()
        self.bad_request()
        self.child_first_err()
        self.swrk_first_err()
        self.bad_keep_open()
        self.bad_ps_port()
        self.keep_open_first_err()


t = test()
t.run()
