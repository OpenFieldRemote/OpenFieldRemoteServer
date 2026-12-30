# Security

Please report vulnerabilities privately under **Security → Report a vulnerability**, not in a public issue. Say which version is affected, how to reproduce the problem and what it allows.

## Who can connect to a computer

- **The same account.** After you sign in on a computer, your other devices can connect to it without asking. The app can ask at the computer before a new device connects for the first time. This is off by default. The list of allowed devices is kept on that computer.
- **Somebody with an assistance code.** The person at the computer confirms the connection, unless they turned that question off. The server receives the six-digit code to check it. With the question turned off, somebody who controls the server could therefore use the code.
- **Accounts the device was shared with.** Only the account that added a device can share it.

Being the server's owner or an administrator opens nobody else's device. An administrator cannot change the sign-in email of an account that has devices.

## What the server can see

The screen, keystrokes, pointer movements, clipboard and files are encrypted between the two devices. The server sees email addresses, device names, IP addresses, who connects to what and when, and how much data the relay carries.

## What you have to trust

A computer accepts the server's word that a controlling device belongs to the same account. Whoever controls the server machine can therefore change the program or its database and pose as an account. End-to-end encryption prevents listening in, not this. The question at the computer does: a newly registered device gets no further until it is allowed there. It is off by default, needs app version 0.7.26 and does not exist in hosts without a window. It also accepts devices that, according to the server, were registered before it was turned on, so somebody who controls the server can get past it with a false date. Only use a server you trust, or run your own.

The web version depends on the server even more: the browser loads the program itself from it at every visit. Whoever controls the server can change that program and read what it shows and sends. The apps do not load their code from the server.
