# Contributing

Thanks for improving A2A Card Firewall.

1. Open an issue with the A2A field, threat, false positive, or false negative.
2. Link the relevant released A2A specification section or another primary standard.
3. Add a focused regression test. Parser and URL edge cases must demonstrate that malformed untrusted input cannot crash an audit.
4. Run `python -m unittest discover -s tests -v` and `python -m compileall -q a2afirewall`.
5. Explain compatibility and policy impact in the pull request.

Keep the runtime dependency-free unless a dependency materially improves security and auditability. Network fetching and cryptographic verification should remain explicit, opt-in layers rather than hidden behavior in the offline core.
