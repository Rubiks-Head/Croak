# Croak browser harness helpers

This folder holds the CDP driver used by the browser acceptance harnesses.

- cdp.mjs: minimal Chrome DevTools Protocol client. It connects over the browser WebSocket, sends commands, and records events.
- README.md: this file.

The acceptance harnesses under ../ use this driver to open Chrome, load a proxy host, submit a target URL, and save evidence to the evidence folder.

Wire spec: [protocol.md](../../docs/protocol.md)
