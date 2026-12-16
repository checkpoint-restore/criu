#!/usr/bin/python3
"""
`pip uninstall` doesn't support `--prefix`.
https://github.com/pypa/pip/issues/11213
"""
import argparse
import os
import shutil
import site
import subprocess
import sys

# With Python 3.13 the subprocess module now uses the `posix_spawn()`
# function which requires loading the `signal` module:
#     https://docs.python.org/3/whatsnew/3.13.html#subprocess
#
# We need to load this module here, before PYTHONPATH and sys.path
# have been modified to use the path specified with `--prefix`.
#
# flake8: noqa: F401
import signal

import importlib_metadata


def add_site_dir(prefix: str):
    """
    Add site directory with prefix to sys.path and update PYTHONPATH.
    """
    # If prefix is used, we need to make sure that we
    # do not uninstall other packages from the system paths.
    sys.path = []
    site.PREFIXES = [prefix]
    pkgs = site.getsitepackages()
    for path in pkgs:
        site.addsitedir(path)
        if 'dist-packages' in path:
            # Ubuntu / Debian might use both dist- and site- packages.
            site.addsitedir(path.replace('dist-packages', 'site-packages'))
    os.environ['PYTHONPATH'] = os.pathsep.join(sys.path)


def _remove_dist_info(dist_info_path: str):
    """Remove leftover .dist-info directories left by pip with --prefix."""
    if dist_info_path and os.path.isdir(dist_info_path):
        # .dist-info files are not cleaned up when the package
        # has been installed with --prefix.
        # https://github.com/pypa/pip/issues/5573
        shutil.rmtree(dist_info_path)
    if dist_info_path and 'dist-packages' in dist_info_path:
        site_info_path = dist_info_path.replace('dist-packages', 'site-packages')
        if os.path.isdir(site_info_path):
            shutil.rmtree(site_info_path)


def uninstall_module(package_name: str, prefix=None, quiet: bool = False):
    """
    Enable support for '--prefix' with 'pip uninstall'.
    """
    command = [sys.executable, '-m', 'pip', 'uninstall', '-y']
    if quiet:
        command.append('-q')
    command.append(package_name)

    if not prefix:
        try:
            subprocess.check_call(command, env=os.environ)
        except subprocess.CalledProcessError as err:
            print(f'Error uninstalling package {package_name}: {err}')
        return

    add_site_dir(prefix)
    uninstalled = 0
    while True:
        dists = list(importlib_metadata.Distribution.discover(name=package_name))
        if not dists:
            if uninstalled == 0 and not quiet:
                print(f"Skipping {package_name} as it is not installed.")
            return

        dist_info_path = str(dists[0]._path)
        try:
            subprocess.check_call(command, env=os.environ)
        except subprocess.CalledProcessError as err:
            print(f'Error uninstalling package {package_name}: {err}')
            return

        remaining = list(importlib_metadata.Distribution.discover(name=package_name))
        if len(remaining) >= len(dists):
            _remove_dist_info(dist_info_path)
            after = list(importlib_metadata.Distribution.discover(name=package_name))
            if len(after) >= len(dists):
                return
        uninstalled += 1


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('module_name', help='The name of the module to uninstall')
    parser.add_argument('--prefix', help='The prefix where the module was installed')
    parser.add_argument('--quiet', '-q', action='store_true', help='Reduce uninstall output')
    args = parser.parse_args()
    uninstall_module(args.module_name, args.prefix, args.quiet)
