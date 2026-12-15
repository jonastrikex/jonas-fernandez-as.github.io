---
title: "The Hacker Who Won a Porsche by Taking Over the Phone Lines"
description: "How Kevin Poulsen manipulated a radio station's phone lines to win a Porsche, why the stunt turned into a federal manhunt, and what the case still teaches about telecommunications as an attack surface."
date: 2026-12-15
type: "Case File · Hacking History"
category: "Infrastructure"
difficulty: "Beginner"
readingTime: 17
tags: [kevin-poulsen, dark-dante, phone-phreaking, hacking-history, telecommunications, wiretapping]
---

![A Porsche 944 S2](/images/articles/the-hacker-who-won-a-porsche-by-phone/porsche.jpg)

*A Porsche 944 S2, the model offered by a Los Angeles radio station in 1990. Photo: Spanish Coches · CC BY 2.0.*

## The premise

Kevin Poulsen did not steal a car. He did not break into a showroom or trick a dealer. He took over a radio station’s telephone lines so that he would be the caller who won one.

It is an unusually clear example of a security lesson that is easy to forget: the phone network is a computer network. It has access controls, routing decisions, shared resources, and failure modes. When those controls are weak, the consequences are not always digital.

Poulsen, later known as **Dark Dante**, became one of the best-known phone phreaks and hackers of his generation. His story is a mix of technical curiosity, spectacle, and a long federal case that ended with prison and a court-ordered ban on using computers and the internet.

## Part One — The contest

On June 1, 1990, Los Angeles radio station KIIS-FM ran a contest. The prize was a Porsche 944 S2. The winner would be the 102nd caller.

Poulsen reportedly took over all of the station’s telephone lines, ensuring that his call would be the one that got through. The details of the intrusion are part of hacking folklore, but the core of the story is not disputed: he manipulated the telephone system to control who could reach the station and when.

The stunt made news. It also attracted the attention of the FBI.

That is the first lesson: a phone-based attack may look like a prank to the person doing it and like fraud to everyone else. The target is not only the phone company. It is the business depending on the phone line.

## Part Two — The telephone network as an attack surface

![A telephone switchboard and operator](/images/articles/the-hacker-who-won-a-porsche-by-phone/switchboard.jpg)

*A telephone switchboard. The public phone network has its own control plane, routing rules, and trust assumptions. Photo: Joseph A. Carr · Attribution.*

Phone phreaking is older than personal computing. In the 1960s and 1970s, enthusiasts discovered that telephone networks used tones and signaling systems that could be manipulated to route calls, bypass billing, or access internal functions.

By the 1980s, the network was increasingly digital. Central offices used switches and signaling links. Businesses relied on private branch exchanges and lines that connected offices, modems, and early remote-access systems. The telephone network had become a parallel infrastructure for data.

That created a set of security questions that are still familiar:

- **Who controls call routing?** If an attacker can influence which call reaches a destination, they can deny service or redirect traffic.
- **What is the trust boundary?** A line that is supposed to be a simple voice circuit may also carry modem data, fax, alarms, or remote administration.
- **How is access logged?** Telephone fraud and intrusion can leave records, but only if the organization knows to collect them.
- **What happens when the network is the business?** A radio station’s contest depends on call volume and arrival order. A small manipulation can change a random draw into a controlled result.

Poulsen’s generation of hackers did not only attack computers. They studied the systems that moved communications between computers. That history is relevant today: telecommunications infrastructure, VoIP, cellular networks, and cloud telephony are still control planes behind many business processes.

## Part Three — The manhunt

After the Porsche incident, Poulsen went underground. He became a fugitive while the FBI investigated.

The investigation included physical evidence. A storage company cleared out a storage shed in Poulsen’s name for non-payment of rent and found computer equipment inside. That equipment was turned over to the FBI.

Poulsen was later featured on NBC’s *Unsolved Mysteries*. According to the story, the show’s 1-800 telephone lines crashed while the segment aired. The timing is part of why the case became famous: the hacker who manipulated phone lines was associated with another phone-line outage on national television.

He was arrested in April 1991 after an investigation that included the FBI and other investigators.

The arrest did not end the story. In June 1994, Poulsen pleaded guilty to seven counts of conspiracy, fraud, and wiretapping. He was sentenced to five years in a federal penitentiary and banned from using computers or the internet for three years after his release.

At the time, that prohibition was unusual. A court had to decide how to restrict a person whose crime was tied to computer and telephone systems. The answer was a supervised ban on the tools of the trade.

## Part Four — The second act

Poulsen reinvented himself as a journalist. After his release, he worked for SecurityFocus and later became a senior editor at Wired News, where he wrote about security and hacking. He also contributed to The Daily Beast.

He co-created SecureDrop, an open-source platform for secure communication between journalists and sources, alongside Aaron Swartz and James Dolan. The project was originally called DeadDrop and was designed to protect whistleblowers and sources who need to contact reporters without exposing their identity.

He also wrote *Kingpin: How One Hacker Took Over the Billion-Dollar Cybercrime Underground*, a book about the carding world. That book is a separate story. Poulsen’s own case is about telephony, curiosity, and the line between exploration and fraud.

## Part Five — What the case still teaches

The technology has changed. The phone network is now packetized. Calls run over IP. Businesses use cloud PBXs. But the structure of the problem remains:

### 1. Communication infrastructure is part of the attack surface

If a business depends on telephone calls, SMS, or VoIP, then availability and integrity of that service matter. Call routing, number assignment, voicemail, and conferencing are security boundaries, not just IT conveniences.

### 2. Access control is not only for data

Controlling who can place a call, receive a call, or access a line is an access-control problem. Weak credentials on a PBX, exposed management interfaces, and unmonitored forwarding rules can produce fraud, harassment, or service disruption.

### 3. Trust assumptions are targets

The radio contest assumed that the 102nd caller would be random. Poulsen did not change the prize; he changed the path to it. Any process that assumes a telephone call is authentic or unmodified needs a way to verify that assumption.

### 4. Logs matter

Phone fraud and abuse often show up in call detail records: unusual destinations, call forwarding, concurrent calls, or spikes in volume. If nobody reviews the logs, the abuse is invisible until the bill or the complaint arrives.

### 5. Curiosity needs boundaries

Poulsen’s story is often told as a caper. The legal outcome was not a caper. A controlled test is one thing; interfering with a public service and taking a prize is another. The distinction is not only technical. It is authorization.

## Detection and Defense

For organizations that depend on telephony:

- Inventory PBX, VoIP, SIP trunks, call routing, voicemail, and conferencing systems.
- Remove default credentials and restrict management interfaces to a trusted network.
- Require strong authentication for remote extensions and administrative portals.
- Monitor call detail records for unusual forwarding, international destinations, and high-volume patterns.
- Separate voice and data networks where practical; apply segmentation and access rules.
- Review physical access to telephone rooms and network equipment.
- Test business continuity and fraud response: who can disable a compromised line, and how quickly?
- Treat telephone-based social engineering as part of the incident-response plan.

## Key Takeaways

1. **The phone network is a computer network.** Its routing, access controls, and logs deserve security review.
2. **A contest is a trust assumption.** If the arrival order matters, the system must protect it.
3. **Phone fraud is often visible in records.** Call detail logs, forwarding rules, and volume anomalies are detection points.
4. **Physical and network security overlap.** Telephone rooms, switches, and lines are part of the infrastructure.
5. **Authorization separates research from intrusion.** Curiosity is not a defense; scope and permission matter.
6. **People can change after a conviction.** Poulsen’s later work in security journalism and SecureDrop is part of the same complex story, not a footnote.

## Sources and further reading

- Wikipedia: [Kevin Poulsen](https://en.wikipedia.org/wiki/Kevin_Poulsen) — biography and case chronology.
- Jonathan Littman, *The Watchman: The Twisted Life and Crimes of Serial Hacker Kevin Poulsen* (1997).
- Kevin Poulsen, *Kingpin: How One Hacker Took Over the Billion-Dollar Cybercrime Underground* (2011).
- Wikimedia Commons image credits are listed in the captions above.
