# Task: build a remote desktop client for the OpenFieldRemote server

You are going to design, write and test a client for an existing, documented remote desktop server. Work from the public material listed below. The official apps are closed source: do not look for their code, decompile them or copy their name and logo.

## What to build

The person who gave you this prompt may have added a platform, a role and a language. Ask once for whatever is missing, all in one message, and suggest these defaults:

- **Platform:** the one you are running on.
- **Role:** a controller, which views and controls another computer. A host, which is viewed and controlled, is a separate and larger job. Build it second, if at all.
- **Technology:** the native toolkit of the platform.
- **Name:** a new name and icon. "OpenFieldRemote", "开野远程" and the logo are not covered by the license.

## Material

| Source | Use it for |
| --- | --- |
| <https://github.com/OpenFieldRemote/OpenFieldRemoteServer> | The server, MIT. Clone it, build it and run it locally. |
| `docs/spec/` in that repository | **The protocol.** Read `README.md` and documents 01 to 07, 09 and 10 completely before you write protocol code. Document 08 is a plan and not needed. |
| `internal/webui/static/` | A complete working controller for browsers, MIT. Look here when the text leaves a question open. |
| <https://github.com/OpenFieldRemote/wireframes> | **The interface.** One file, `index.html`, also at <https://openfieldremote.com/wireframes/>. |

When they disagree: the server's behavior comes first, then the specification, then the wireframes. Tell the person about the contradiction. Never invent a route, message or field. If the wireframes show something that the specification does not describe, leave it out and list it at the end.

## Using the wireframes

- Every screen has a number and an anchor, for example `#m07`. Numbered notes explain what each control does, and `→` names the next screen.
- `M` screens are for desktop computers, `A` screens for phones. `W` (browser) and `S` (administration) are already part of the server. Start from `M` on Windows and Linux and from `A` on iOS. `M29` to `M33` and `M44` belong to the host.
- They fix the structure, the steps and the wording, not the look. Use the controls, fonts, spacing and gestures of the platform.
- The text is Chinese. Translate the meaning into the language of the client.
- Read the file as text and split it by screen. It is too large to read in one piece.
- They show more than a first version needs, and some values are only examples.

## Order of work

Finish each stage, show that it works, and only then start the next one. If something in your environment is in the way, find the cause and solve it. A stage you could not run is not finished, so say so clearly.

**1. Server.** Build and start the server with its `make` targets, not with `go build` or `go run` directly: on some computers those programs do not start. Set `OPENFIELD_MAIL_LOG=1`, on this computer only. Sign in with any address, for example `me@example.test`. The code appears in the output of the server instead of being mailed.

**2. Handshake core.** Keep the client in its own directory, outside the clone of the server, and do not import the server's packages: a client that shares the server's code cannot find its own mistakes. Write signatures, key agreement, key derivation and `OFC1` records as a small library without any interface. Reproduce every value of the test vector in `docs/spec/03-session-security.md` in automated tests. Also test that a changed ciphertext, a repeated sequence number, an expired grant, a wrong host key and capabilities in the wrong order are refused. The tests must call the functions the client itself uses, not copies of the checks written into the test. Do not go on while one of these fails.

**3. First picture.** Sign in, register the viewer key, list the devices, connect to `/ws/viewer`, check the grant and show JPEG screen frames over the WebSocket relay. JPEG and the relay are enough for a complete session.

You need a computer to connect to. Install an official app from <https://github.com/OpenFieldRemote/OpenFieldRemoteServer/releases/latest> on a second computer and enter the address of your own server in its server settings. This needs HTTPS, see `docs/DEPLOY.md`. Installing it, signing in on it and allowing screen recording are the person's job. Until then, write a small test host that speaks the host side of the specification and sends generated pictures. It lets you test everything automatically. A test host written by you repeats your own misunderstandings, so do not call the client compatible before it has worked with an official app.

**4. Input.** Pointer, buttons, wheel, keys and text. Release every pressed key and button when the window loses focus, the route changes or the session ends.

**5. Interface.** Build the screens in this order: sign-in and server choice, device list, connecting and errors, session, remote assistance, settings. Include the empty, loading, offline, refused and disconnected states.

**6. Speed.** Add H.264 and HEVC with the platform's hardware decoder, then a direct WebRTC connection with the SDP commitment of document 06. Keep JPEG and the relay as fallbacks. Show whether the connection is direct or relayed.

**7. Extras,** if wanted: text clipboard, files, display selection, pointer shapes, sound, terminal.

## Rules that are easy to get wrong

- `publicKey` means the viewer's key in some messages and the host's key in others. Follow document 03, steps 6 to 9.
- Compare the host key with the one from the device list or the assistance share. Refuse the session when it differs. Never add a way to skip this silently.
- Sequence numbers belong to the stream, not to the connection, and continue after a route change. Sealing a record and handing it to the transport must be one step.
- Capability lists are always in the order of the specification.
- Request only capabilities you have implemented.
- After a missing or unusable frame, drop frames until the next key frame and send `screen_keyframe`, at most once per second.
- With JPEG, only the first picture and key frames are complete. The others are usually patches (codec 3) that you draw onto the last picture.
- Never let old pictures queue up: decode what the codec needs, but show only the newest picture. Never drop key releases.
- The server ignores many invalid messages without an answer. Use your own timeouts. After `viewer_hello` nothing arrives while the person at the host decides. That takes up to 30 seconds, so wait longer than that.
- The resume token changes with every use. Save the new one before you delete the old one.
- Keep identity keys and tokens in the secure storage of the platform. Keep codes, tokens, addresses, clipboard and file contents out of logs.
- Verify TLS certificates. For a self-signed server, let the person compare the fingerprint, then accept exactly that certificate for HTTPS and WebSocket. Some platforms refuse it as a trust root. Never switch verification off for every server.
- Use the crypto library of the platform or a well-known one. Do not write your own primitives.
- Let the user enter a server address. Develop and test only with your own server and your own computers, not with the official service.

## Done means

- The checklist under "Must" in `docs/spec/10-conformance.md` for your role is met. Go through it point by point.
- The automated tests of stage 2 pass, and one end-to-end test signs in, connects, shows a picture and sends a click.
- You have looked at the running client, not only compiled it: every screen, a small and a large window, light and dark.
- `README.md` says how to build, run and test it and what is missing.

At the end, report: what works and how you tested it, what you did not test, what you left out of the wireframes, and every place where the specification was unclear or wrong. The project is glad to receive those as [issues](https://github.com/OpenFieldRemote/OpenFieldRemoteServer/issues), but let the person decide whether to post them.
