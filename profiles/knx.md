# Profile: KNX (informative, working draft)

Working draft, not verified against an implementation. Feedback from people who plan, install
or live with KNX is welcome; the last section lists what is open.

KNX has no permissions: whoever can send on the bus can switch everything on it. The mandate is
therefore the only limit an agent meets, and this profile is careful about what reaches the bus.

## Scope

This profile describes the KNX side, called **adapter** here: how resources are formed from a
KNX installation, which states they have and which telegrams an action becomes. Authorization,
mandates, approvals, the audit log and the connection to the agent belong to the gateway in
front of it. The adapter gets an evaluated request (resource, action, parameters) and nothing
else from the agent. It never takes a group address, a datapoint type or a raw value from a
request.

"Group address" is abbreviated GA, "datapoint type" DPT.

## From group addresses to resources

A GA is not a device. `1/1/5` says neither whether it switches a lamp or a pump nor where the
result is reported. A resource is a **bundle of named points**, each with a role, a GA, a DPT and
a direction. A dimmable light, for example:

| Role | GA | DPT | Direction |
|---|---|---|---|
| switch | 1/1/5 | 1.001 | send |
| switch, status | 2/1/5 | 1.011 | receive |
| brightness | 1/3/5 | 5.001 | send |
| brightness, status | 2/3/5 | 5.001 | receive |

### Where the bundle comes from

The normal source is the ETS project (`.knxproj`). Reading the devices over the bus is no
substitute: it yields addresses and links but no names, rooms or meanings, and it needs the
management services an adapter should not have (see "What the adapter never sends").

| Source | What it yields | Limits |
|---|---|---|
| A **function** in ETS with its type and the roles of its GAs | bundle, room, proposed category | ETS knows lights, sun protection and heating only. Many projects contain no functions. |
| A **channel of an actuator**: its communication objects, their flags, DPTs and texts, and the GAs linked to them | bundle of command, value and status | The category stays open where the channel only switches. |
| A **list of GAs** (CSV or XML export) | names and DPTs of single points | A human puts the bundle together. |
| **Listening** while a human presses a button | a GA and the value seen on it | The DPT is a guess. Only on request, for a short time; the recording is discarded, because it shows who is at home and when. |

Some points matter when an actuator channel is read:

- What an object lacks in the project (DPT, flags, text) comes from the application program of
  the device, which is part of the project file.
- Flags and DPT do not suffice. The switching input of an actuator and the status input of a
  push button can have the same flags and the same DPT. The object text tells them apart; an
  adapter that cannot tell proposes nothing.
- The room of an actuator is often not the room of what it switches; many actuators sit in a
  distribution board. The proposed room is that of the function, otherwise one recognized in the
  names of the GAs, otherwise that of the actuator, but never a distribution board.

### What the household confirms

Everything above is a **proposal**. It becomes a resource once a human has taken it over. What
nobody has taken over is not in the resource directory, and a request for it is denied.

Taking over is meant to be quick. The household sees one list, grouped by room, floor or kind, and
takes over a whole group with one action, up to the whole house. The action covers exactly the
entries that were shown, and never those of the last row below. Next to it stands in plain words
what it does.

| Proposal | Examples | Taken over |
|---|---|---|
| recognized | lights, blinds, heating circuits, measured values | together; not critical |
| switches something unknown | a switching channel whose load the project does not tell | together, as `switch` and **marked critical** (SPEC-v0 section 4, step 5) |
| physical access, water or gas, alarm | `gate`, `lock`, `valve`, `alarm`, `siren` | one by one |

The second row keeps the list short and the house safe. To KNX, a ceiling lamp and a chlorine
pump look the same: both are DPT 1.001. Such a resource works at once, and a human confirms each
switching until the household has said what is connected. It can say so later and for many
entries together.

A name never decides alone. Words such as "lamp" or "gate" sort the proposals; the action of the
human on the list that shows them is what removes or avoids the critical marking (SPEC-v0
section 3.4).

Taking a resource over changes no mandate. What an agent may do is in its mandate, but a rule that
is already there can cover the new resource at once, for example a rule for all lights. The
household is told so before it takes the resource over (SPEC-v0 section 3.4).

## Identifiers

| Home-Mandate | KNX | Note |
|---|---|---|
| `entity_id` | an identifier the implementation assigns, e.g. `knx:7f3k9q2m` | Never derived from a name or a GA, never used again. The table that maps it to the points belongs in the backup. |
| areas | identifiers the implementation assigns to the building, floor and room | The set holds the whole chain (room, floor, building), at most 16. Distribution boards are not areas. |

No identifier of ETS serves as `entity_id` directly. The attribute `Puid` is unique within a
project and is not given to another element after a deletion. A copy of a project, however, has
the same `Puid` values and goes on counting from the same number, so the same `Puid` can mean two
things in two projects. The attribute `Id` carries no such promise. GAs get renumbered.

For every resource the implementation therefore keeps two more things:

- the **anchor**, which thing in ETS it is: the GUID of the project, the `Puid` of the actuator,
  the communication object, and the `Puid` of the command GA;
- the **fingerprint**, what a command does: the GAs, their DPTs, and every communication object
  that receives them.

### Importing the project again

The import compares and shows only the differences.

| Found | Result |
|---|---|
| nothing changed | no message |
| name changed | same resource, new name |
| individual address of a device changed | same resource; neither anchor nor fingerprint contains it |
| room changed | same resource; the household is told which mandates are affected (SPEC-v0 section 3.4) |
| GA renumbered, anchor and receivers the same | same resource, with a note |
| other receivers, other DPT or other object of the actuator | treated as a **new** resource: critical until a human has seen it |
| command GA deleted and created again, same object of the actuator | The GA has a new `Puid`, also with the same number and name. Treated as a new resource, shown as the successor of the old one; one action of a human keeps the identifier. |
| element gone | resource removed, identifier not used again, affected mandates named |
| other project GUID, anchors (without the GUID) and fingerprints match | shown as a copy of the known project; one action takes over what matches |
| other project GUID, no match | shown as a different project; nothing is taken over |

The fingerprint is there for the case "other receivers": if a door opener is linked to the GA of a
lamp, name and `Puid` stay the same, and only the list of receivers shows it. Which push buttons
send on the GA is not part of it: that does not change what a command does.

Two changes stay invisible: another load on the same terminal, and a change in ETS that was never
loaded into the device. The project records when a device was last loaded, so an implementation
can at least point out the second.

Until the project is imported again, the adapter works with the old GAs. If a GA has been given
another purpose in the meantime, a command reaches the wrong device. The project therefore has to
be imported after every change of GAs that was loaded into the devices, and an implementation
says so.

## Categories

| Category | From | Note |
|---|---|---|
| `light` | light functions; dimming and colour channels; a switching channel the household calls a light | |
| `switch` | all other switching channels | critical until the household has said what is connected |
| `cover` | sun protection functions; shutter and blind channels | For windows an implementation suggests marking the resource critical. |
| `climate` | heating functions; heating channels and room controllers with a setpoint | |
| `select` | the operating mode of a heating circuit (DPT 20.102), as a resource of its own | comfort, standby and so on are presets, not a `mode` of `climate.set_mode` (SPEC-v0 section 5) |
| `fan` | ventilation with a speed in percent | |
| `gate`, `lock`, `valve`, `alarm`, `siren` | only as stated by the household | ETS has no function type for them. |
| `scene` | a GA of DPT 17.001 or 18.001 together with one scene number | one resource per number |
| `number` | only as stated by the household, with unit and range | |
| `sensor` | measured values and status objects that belong to no other resource | Presence, window contacts and consumption are personal data (SPEC-v0 section 13). |

`other` is not used. `other.set` has no parameter, so nobody could see which value is written.

## Actions

| Action | Telegram | Note |
|---|---|---|
| `light.turn_on`, `light.turn_off`, `switch.turn_on`, `switch.turn_off` | 1.001: 1, 0 | |
| `light.set` (`brightness`) | 5.001 | otherwise by steps, see "Relative objects" |
| `light.set` (`color_temp_kelvin`) | 7.600 | A lamp that takes the share of cold white in percent (5.001) needs its warmest and coldest value in kelvin, stated once by the household. |
| `light.set` (`hue`, `saturation`) | 5.003 and 5.001, or 232.600, 251.600, 242.600 | see "Colour" |
| `cover.open`, `cover.close` | 1.008: 0, 1 | 0 is up. |
| `cover.stop` | stop object (1.010, 1.017, 1.007) | A combined stop and step object (1.007) turns the slats of a blind that stands still. It is sent only to a channel without slats or while the blind moves. |
| `cover.set_position`, `cover.set_tilt` | 5.001: 100 minus the value | KNX counts percent closed, the vocabulary percent **open**. A channel set up the other way round is stated by the household. |
| `climate.set_temperature` (`temperature`) | 9.001, or a setpoint shift | see "Temperatures". A setpoint in degrees Fahrenheit (9.027) takes `temperature_f`. |
| `climate.set_mode` (`mode`) | 20.105 or 1.100 | see "Climate modes" |
| `select.set` (`option`) | 20.102 | `auto` 0, `comfort` 1, `standby` 2, `economy` 3, `building_protection` 4 |
| `fan.set_speed` (`speed`) | 5.001 | |
| `gate.open`, `gate.close`, `valve.open`, `valve.close` | 1 bit, meaning stated by the household | If one impulse opens, stops and closes in turn, every command counts as `open`, which is critical. |
| `lock.lock`, `lock.unlock` | 1 bit, meaning stated by the household | Until it is stated, both commands count as `unlock`, which is critical. |
| `alarm.arm` (`mode`), `alarm.disarm` | 1 bit, meaning stated by the household | One bit carries no mode. The household states for each GA which `mode` it stands for; a mode without a GA is `not_supported` (SPEC-v0 section 11.1 item 11). `disarm` is critical. |
| `scene.activate` | 17.001, or 18.001 with the bit "learn" cleared | critical. With the bit set, the devices would overwrite the stored scene. |
| `number.set` (`value`) | the DPT of the GA | within the stated range only |

### Toggling

In KNX it is usually the push button that toggles: it listens to the status object and sends the
opposite, so "on" or "off" is what travels on the bus. Wall switches keep working that way; this
profile changes nothing about them.

A request to toggle is handled in the same manner. The vocabulary has no action for it, so it is
resolved **before the evaluation**, for `light`, `switch` and `fan`:

1. Take the fresh status of the resource. Without one, refuse.
2. "On" becomes `turn_off`, "off" becomes `turn_on`. The mandate is evaluated for that action, and a
   human who is asked sees it.
3. The adapter sends this absolute command, never "toggle".

For several resources each one is resolved by its own status and evaluated by itself (SPEC-v0
section 4.4): of six LEDs of which four are on, four are then off and two on. Whoever wants all of
them in the same state asks for `turn_on` or `turn_off`.

A repeated request must not toggle back. A gateway that offers toggling therefore recognizes a
repeated call (SPEC-v0 section 11.1 item 12) and answers it with the outcome of the first.

Some devices only have an input that toggles, such as an impulse relay. With a status object they
offer `turn_on` and `turn_off`: the adapter sends the impulse only if the status differs from the
target, waits for the status and never sends the impulse again because an answer is missing.
Without a status object both actions are `not_supported`. For `gate` every impulse still counts
as `open`.

### Climate modes

| `mode` | 20.105 |
|---|---|
| `auto` | 0 |
| `heat` | 1 |
| `cool` | 3 |
| `precooling` | 5 |
| `off` | 6 |
| `emergency_heat` | 8 |
| `fan_only` | 9 |
| `dry` | 14 |

Other values of 20.105 are not offered. DPT 1.100 knows `cool` (0) and `heat` (1); it is offered
only if it acts on this one circuit and not on the whole heating system.

### Temperatures

DPT 9.001 cannot represent every hundredth of a degree: 21.50 °C exists, 21.51 °C does not. A
value that the DPT cannot represent is refused, never rounded (SPEC-v0 section 4.5).

Many heating circuits have no object for an absolute setpoint, only a **setpoint shift** (9.002)
and the current setpoint (9.001). The agent and the mandate still use the absolute temperature.
The adapter computes

    new shift = current shift + (requested temperature - current setpoint)

It needs a fresh value of both and refuses the request without them. Afterwards the current
setpoint has to show the requested temperature; otherwise, for example because the actuator
limits the shift, the action is reported as failed. The shift is an absolute value of its own:
sent twice, it has the same effect as once.

### Relative objects

Dimming objects of DPT 3.007 change a quantity by a step: brightness, colour temperature, hue. A
constraint can only be checked against a value that is known before the command is sent, so the
request always names the **target**. "A bit brighter" at 30 % becomes `light.set` with, for
example, `brightness` 45, and the mandate is evaluated for 45.

| The channel has | Then |
|---|---|
| an absolute object for the quantity | The adapter uses it and leaves 3.007 alone. |
| 3.007 and a status object for the quantity (for example 5.001) | The adapter moves to the target in steps, as below. |
| 3.007 without a status object | The action is `not_supported`. Switching on and off still works. |

Moving in steps:

1. Without a fresh status, refuse.
2. Choose the largest step that does not pass the target: 50, 25, 12.5, 6.25, 3.1 or 1.6 percent.
   If there is none, the target is reached.
3. Send it and wait for the status.
4. If the status does not arrive, moves the wrong way or has passed the target, stop and report
   the action as failed. Otherwise go on with 2.

The adapter never sends a step again because an answer is missing: two steps are twice the
change. It does not use "start dimming" and "stop": if the stop is lost, the light runs to the
end.

The result can lie up to 2 percent short of the target, on the side the light came from. Beyond the
target it can lie only by the rounding of the status object, less than half a percent. Coming from
below, the light therefore keeps a `max` of the mandate within that rounding, but can end just
below a `min`.

Which direction a step takes is fixed for brightness. For colour temperature it depends on the
actuator whether "up" is warmer or colder; if the object text does not tell, the household does.

### Colour

Most colour objects hold a whole number from 0 to 255 for each channel. Not every pair of `hue`
and `saturation` has an exact counterpart, so the adapter sends the **nearest** colour. The
darker the light, the larger the difference: hue 30 with saturation 50 comes out as 29.8 degrees
at full brightness and as 27.7 degrees at 10 % if brightness is part of the same RGB value.

- If the channel has a brightness object of its own, the adapter sends the colour at full
  brightness and sets the brightness separately. At a saturation of 20 % or more the hue is then
  at most about one degree off.
- If it has none, the adapter keeps the current brightness. Without knowing it, it refuses.

A household that limits `hue` or `saturation` should know that the light can end slightly beyond
the limit. Interfaces should say so where such a rule is written.

A telegram that also carries something the request did not name, such as a transition time
(249.600), is sent only if that part can be marked as not valid.

## State and `read`

State comes from the status objects. The adapter listens, and asks actively only after it has
connected and only for objects that answer read requests.

| Category | Returned by `read` |
|---|---|
| `light` | on or off, brightness, colour temperature, hue, saturation |
| `switch`, `siren` | on or off |
| `cover` | position and tilt in percent open |
| `climate` | current temperature, setpoint, mode |
| `select`, `number` | current option, current value with its unit |
| `fan` | on or off, speed |
| `gate`, `lock`, `valve`, `alarm` | the state, as stated by the household |
| `sensor` | the value with its unit |
| `scene` | nothing |

- A state nobody has reported is `unknown`, never "off".
- A state derived from a command the adapter sent itself is marked as assumed. It is no basis for
  "already in this state" or for what an approver is shown (SPEC-v0 section 11.1 item 10).
- A command that was sent is not yet a command that was carried out. Only the status object
  confirms it.
- Free text (DPT 16.x) and access data (DPT 15.000) are never returned (SPEC-v0 section 11.8).

## Central addresses, scenes and logic

A GA that reaches several resources, such as "all lights off", is a **group** (SPEC-v0 section
4.4). Its members are the resources whose objects receive it. The request is evaluated for every
member and carried out on the members' own GAs, never on the central one. If one of the
receivers belongs to no known resource, the group is not offered.

The project does not show everything that reacts to a telegram: logic inside a device, a
visualization, devices outside the project. For every resource an implementation therefore shows
what else receives its GA, and suggests the critical marking if a logic module is among them
(SPEC-v0 section 12.4).

## What the adapter never sends

- anything on a GA that is not a command point of a resource the household has taken over;
- management services: programming, memory and property access, restart, individual addresses. An
  adapter that has them could reprogram or lock devices;
- values on objects for locking, forced control (2.x), wind and rain alarm, window contacts and
  time, or on a status GA; answers in the name of another device;
- a command again after the connection broke (SPEC-v0 section 11.1 item 9). Only the repetition
  that the transport protocol itself provides takes place.

It also limits its rate. The bus carries 9600 bits per second for the whole line, and a flooded
bus keeps wall switches from working.

## Connections

The connection changes neither resources nor actions, only the protection.

| Connection | Protection up to the bus |
|---|---|
| KNX IP Secure Tunnelling (TCP) | encrypted, with a password per tunnel |
| KNX IP Secure Routing | encrypted with one backbone key that all participants share |
| USB, serial (TP-UART) | physical access |
| Tunnelling (UDP, TCP) without Secure | none |
| Routing (multicast) without Secure | none; every device in the network can write |

An adapter supports all of them and uses the secure one where the interface offers it. A
connection without protection works after the household has confirmed a notice that says what it
means.

**The only path.** KNX IP interfaces listen on the local network, usually on port 3671. An agent
that runs in the same network could talk to the interface directly, and no mandate would apply
(SPEC-v0 section 12.3). The interface therefore belongs in a network segment the agent cannot reach,
unsecured tunnels are switched off where Secure is used, and the port is never opened to the
internet. An adapter can check at setup whether the interface accepts unsecured connections, and
show it.

**Line couplers.** Couplers forward only the GAs in their filter tables. The GAs of all resources
have to be linked to the tunnel the adapter uses in ETS, or commands and states are lost
without an error.

### KNX Secure

IP Secure protects the way to the interface, Data Secure a single GA up to the device. Whether a
household uses either is its own decision; **this profile requires neither**, also not for
`gate`, `lock`, `valve` and `alarm`.

- For such a resource without Data Secure an implementation shows a notice: anyone with access to
  the bus cable can send the command and forge the state, including "locked" and "armed". The
  notice does not block anything.
- What the project secures stays secured. The adapter never falls back to an unsecured connection
  or an unsecured telegram, and discards unsecured telegrams on a secured GA.
- It checks the device authentication of the interface.
- It stores the sequence numbers of Data Secure durably, also across a restored backup. Otherwise
  devices reject its telegrams, or it accepts old ones.

## Importing the files safely

An ETS project and a keyring (`.knxkeys`) contain passwords and keys.

- They are processed locally. The file and its password are not kept after the import.
- Of the keyring, only the keys of the interface in use and of the GAs in use are kept. Keys that
  allow programming devices (tool keys) are discarded.
- None of it appears in a log, the audit log, the interface or an answer to an agent.
- The files are untrusted input: limits on the size of archive and XML, no external entities, and
  names follow the rules for displayed text (SPEC-v0 section 3.1 item 8).
- The password of a protected project is entered by the household. An implementation does not offer
  a way around it.

## Open questions

1. Do the `Puid` values survive the move of a project from ETS 5 to ETS 6? Within ETS 5 a test
   project kept them when it was copied, a GA renumbered and a device given another address or
   room.
2. When do actuators send their status while dimming: during the movement or only at its end? This
   decides how well moving in steps works.
3. Nearest colour and moving in steps can miss the evaluated value slightly, while SPEC-v0 section
   4.5 rules out rounding a constrained value. Does the specification need wording for what a device
   can represent?
4. How should a colour be divided between the colour channels and the white channel of an RGBW light
   (DPT 251.600)?
5. How widespread are setpoint shifts that count steps instead of kelvin (DPT 6.010)? They need the
   step size, which is a parameter of the device.
6. Does the semantic export of ETS 6 describe resources better than functions and channels do?
7. KNX IoT has an authorization model of its own. How does it fit?
8. Which send rate is safe in practice?

KNX is a trademark of the KNX Association. This profile is not affiliated with it.
