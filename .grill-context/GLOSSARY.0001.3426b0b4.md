---
fragment: 3426b0b4
generation: 0001
branch: main
---

~ Proof
  What a caller shows to get a gateway token, or what a person gives to approve a policy change or to elevate: a passkey on the phone, Touch ID, the sudo password, its tailnet machine, or a platform token. The policy of each installation names the proofs it accepts. A proof is never sent with an API call.
  was: What a caller shows one time to get a gateway token: a person's approval, its tailnet machine, or a platform token. It is never sent with an API call.
  avoid: credentials, authentication (for the proof itself)

+ Base grant
  A grant of a narrow secret that you and your agents both get.
  avoid: default grant
  under: Control

+ Broad grant
  A grant of a broader secret of a tool that a caller gets only with a proof, for a short time.
  avoid: admin grant, elevated permission
  under: Control

+ Elevation
  A short time, 15 minutes, in which one command of yours uses the broad grants, after a proof.
  avoid: sudo mode, escalation
  under: Control

+ Operation rule
  A part of a grant that names the HTTP methods and paths that the grant allows, and the operations that it marks for an approval.
  avoid: permission, scope (for the rule)
  under: Control

+ Staged policy
  A policy that was sent to the tool gateway and is not in force yet. Its changes that take rights away apply at once; its changes that add rights wait for a proof.
  avoid: pending config, draft policy
  under: Control
