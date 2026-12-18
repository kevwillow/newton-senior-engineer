# newton-mcp

The MCP server and the owner's approval command of **Newton**: an AI agent such as Claude Code plans a change to
your OpenWrt router or Active Directory domain, you approve it, the undo is armed on the device before Newton
writes, and the change is kept only after fresh checks pass.

**This package alone is not a working Newton install.** The server needs the rest of the repository (the change
scripts, the program it puts on the router) and a separate `newton` account that holds the router keys. Install
Newton from the repository instead:

```text
Install Newton from https://github.com/kevwillow/newton-senior-engineer and follow SETUP.md there.
```

(paste that into Claude Code on the Linux machine that will manage your router), or follow the
[manual install](https://github.com/kevwillow/newton-senior-engineer/blob/main/docs/INSTALL.md).

- Source, docs and the security model: <https://github.com/kevwillow/newton-senior-engineer/>
- How to report a security hole: <https://github.com/kevwillow/newton-senior-engineer/blob/main/SECURITY.md>
- Website: <https://gurutechnology.services/newton-engineer/>

Commands in this package: `newton-mcp` (the MCP server), `newton-approve` (the owner's approval), `newton-enrol`
(approval enrolment) and `newton-rpcd`.

Released under the MIT License.
