"""A gate for a coding agent's shell commands.

``ainir mcp proxy`` judges tool calls that go through MCP.  An agent with a
shell does not need MCP: a malicious skill simply tells it to run a script.
This package puts the same idea in front of the shell.  Before a command runs
it is one of three things:

* **passed**: every program in it has a reviewed contract for this exact form;
* **isolated**: the gate cannot prove what it does, so the whole command runs
  in a box whose limits hold whatever it does;
* **refused**: it does something the contracts forbid, or runs a skill's code
  that no person has reviewed.

Modules: ``parse`` (what the command says), ``contracts`` and
``program_contracts.yaml`` (what programs do), ``facts`` (what is on this
machine), ``assess`` (the pure verdict), ``trees`` and ``reviews`` (a person's
signed review of a skill), ``box`` (isolation), ``receipts``, ``policy`` (the
signed configuration), ``gate``, ``hook`` and ``cli``.

Like the MCP proxy, this is host-side code around AiNIR's core, not part of
the core: the core still executes nothing.
"""
