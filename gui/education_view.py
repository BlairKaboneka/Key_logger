"""Cybersecurity Education page (Module F).

The content is written for university students and stays at the CONCEPTUAL
level: it explains how keyloggers work and how to defend against them, without
giving instructions for building or hiding one.
"""
import customtkinter as ctk

from config.settings import COLORS
from gui.widgets import PageHeader, font

# Each topic: (title, [paragraph, ...]). A paragraph starting with "•" is a bullet.
TOPICS = [
    ("1. What is a keylogger?", [
        "A keylogger (keystroke logger) is software or hardware that records the keys a person presses.",
        "Keystroke logging is not always illegal. Employers (with policy and consent), parents (for child "
        "safety) and usability researchers sometimes use it openly. It becomes a crime when it is installed "
        "or used on someone else's device WITHOUT their knowledge and permission.",
        "What makes a keylogger dangerous is the combination of three things:",
        "• Capture: it sees what you type, including passwords, messages and card numbers.",
        "• Storage: it keeps that data in a file or in memory.",
        "• Exfiltration: it sends the data to someone else (e-mail, web server, cloud storage).",
        "This project's simulator performs only the first step, inside one text box, with your consent. "
        "It never stores secrets and never sends anything anywhere.",
        "Legal note: installing monitoring software on a computer you do not own or administer breaks "
        "computer-misuse and cybercrime laws in most countries (for example Tanzania's Cybercrimes Act, "
        "2015). Practise only on your own systems.",
    ]),
    ("2. Types of keyloggers", [
        "Keyloggers are grouped by where they sit between your fingers and the application.",
        "• Hardware keyloggers: a small device between the keyboard and the computer, or built into a "
        "keyboard, cable or adapter.",
        "• User-mode software: runs like an ordinary program and watches keyboard events through "
        "operating-system features.",
        "• Kernel-mode software: runs with the highest privileges (as a driver), is harder to see and "
        "harder to remove.",
        "• Form-grabbers and browser-based loggers: capture what is typed into web forms or via "
        "malicious browser extensions, sometimes before encryption is applied.",
        "• Memory- or API-level loggers: watch data as programs pass it around internally.",
        "• Related spyware: screen recorders, clipboard monitors and 'stalkerware' that bundle keystroke "
        "logging with other surveillance.",
        "• Acoustic / electromagnetic attacks: research techniques that infer keystrokes from sound or "
        "emissions. They are rare, but they show that input can leak without any software on the victim.",
    ]),
    ("3. How keyloggers work", [
        "A keystroke travels through layers: keyboard → keyboard controller/USB → driver → operating "
        "system input system → the active application. A keylogger can sit at one of these layers and copy "
        "the data as it passes.",
        "The generic life cycle of keylogging malware is:",
        "• 1. Delivery: the program reaches the machine (see topic 4).",
        "• 2. Persistence: it arranges to start again after a reboot.",
        "• 3. Capture: it receives or polls keystroke information.",
        "• 4. Storage: it buffers the data, often with timestamps and the window title.",
        "• 5. Exfiltration: it sends the buffer to the attacker.",
        "Our simulator demonstrates step 3 in the safest possible form: the application receives key "
        "events for ONE of its own text boxes, which Tkinter delivers only while that box has focus. "
        "Real malicious tools differ by listening far outside their own window and by hiding - which is "
        "exactly why they are dangerous and why this project refuses to do either.",
    ]),
    ("4. Common distribution methods", [
        "Keyloggers rarely arrive by themselves. Typical delivery routes are:",
        "• Phishing e-mails with malicious attachments or links.",
        "• Trojanised software: cracked programs, fake installers, 'free' tools from unofficial sites.",
        "• Drive-by downloads from compromised or malicious web pages.",
        "• Malicious or hijacked browser extensions.",
        "• Infected USB drives and other removable media.",
        "• Bundled with other malware (a remote-access trojan that includes a keylogging feature).",
        "• Supply-chain compromise of a legitimate update or library.",
        "• Direct physical access (someone plugs in a hardware logger or installs software).",
        "Almost all of these depend on the user running something untrusted, which is why user awareness is "
        "a core defence.",
    ]),
    ("5. Risks associated with keyloggers", [
        "• Credential theft: usernames and passwords for e-mail, banking, social media, university portals.",
        "• Financial loss: card numbers, mobile-money PINs and banking sessions can be abused.",
        "• Identity theft and privacy invasion: private messages and personal details are exposed.",
        "• Corporate and academic espionage: research, source code and confidential documents.",
        "• Account takeover chains: one stolen password can unlock many accounts if it is reused.",
        "• Reputation and legal damage for the victim and for the organisation that lost the data.",
        "The harm is often silent: victims commonly notice only after money or accounts are lost.",
    ]),
    ("6. Hardware versus software keyloggers", [
        "Hardware keyloggers",
        "• Strengths (for an attacker): invisible to antivirus, independent of the operating system, "
        "work immediately.",
        "• Weaknesses: need physical access, can be spotted by looking at cables and ports, cannot see "
        "on-screen virtual keyboards or text pasted from a password manager.",
        "• Defence: inspect cables and ports, lock rooms, use tamper-evident seals, limit who can touch "
        "shared machines.",
        "Software keyloggers",
        "• Strengths: can be installed remotely, can capture window titles, clipboard and screenshots, "
        "and can send data over the internet.",
        "• Weaknesses: leave traces (processes, files, network traffic) that security tools can find.",
        "• Defence: patching, antivirus / endpoint protection, least privilege, application control, "
        "network monitoring.",
    ]),
    ("7. How attackers exploit keyloggers", [
        "Captured keystrokes are valuable only after they are turned into access or money. In general terms:",
        "• Logs are searched for credentials and for the website or window they were typed into.",
        "• Stolen passwords are tried on other services (credential stuffing) because many people reuse them.",
        "• Access to e-mail allows password resets for other accounts.",
        "• Stolen data may be sold, used for fraud (for example business e-mail compromise) or used to "
        "move deeper into an organisation.",
        "• Attackers also combine keylogging with session-cookie theft and screenshots to bypass weak "
        "protections.",
        "Takeaway for defenders: a password alone is a weak barrier. Multi-factor authentication and "
        "unique passwords limit what a stolen keystroke log is worth.",
    ]),
    ("8. Keylogger detection techniques", [
        "• Antivirus / EDR: signature and behaviour-based detection of known and suspicious programs.",
        "• Process and startup review: look for unknown programs, odd file locations (temp or download "
        "folders), disguised names and programs that start automatically.",
        "• Network monitoring: unexpected outbound connections or regular small uploads.",
        "• Driver and extension audits: unknown kernel drivers or browser extensions.",
        "• Integrity checks: unexpected changes to system files or settings.",
        "• Physical inspection: for hardware devices on keyboards, ports and cables.",
        "What this project's detector does: it reads normal process information and scores simple "
        "indicators (for example a program running from a temporary folder or a command line that mentions "
        "a keyboard-hooking library). A name alone is never treated as proof.",
        "Limitations: this is heuristic detection. It can produce false positives (legitimate macro, "
        "accessibility and remote-support tools use similar features) and false negatives (kernel-level, "
        "hardware and well-disguised keyloggers). A clean scan is not a guarantee.",
    ]),
    ("9. Prevention strategies", [
        "• Use multi-factor authentication everywhere it is offered.",
        "• Use a password manager and unique passwords; autofill avoids typing secrets on the keyboard.",
        "• Keep the operating system, browser and apps updated.",
        "• Install software only from official sources; avoid cracked programs.",
        "• Be careful with e-mail attachments and links; verify unexpected requests.",
        "• Use a standard (non-administrator) account for daily work.",
        "• Review browser extensions and remove those you do not need.",
        "• Control USB devices and inspect shared or public computers; do not type sensitive data on them.",
        "• Encrypt devices and back up data.",
        "• Train users: awareness prevents most infections.",
    ]),
    ("10. Importance of antivirus and endpoint protection", [
        "Antivirus and endpoint detection and response (EDR) tools are the main defence against software "
        "keyloggers because they work continuously and combine several techniques.",
        "• Real-time protection scans files as they are downloaded or run.",
        "• Behavioural analysis flags programs that act like spyware even if they are new.",
        "• Web and e-mail protection blocks many delivery routes.",
        "• Central management lets organisations see and respond to threats across all devices.",
        "• Regular updates keep detection current.",
        "No single tool is perfect. Security works in layers (defence in depth): protection software, "
        "updates, least privilege, multi-factor authentication, network monitoring and informed users. "
        "Tools like the detector in this project are for learning; they supplement, never replace, "
        "professional endpoint protection.",
    ]),
]


class EducationView(ctk.CTkFrame):
    def __init__(self, parent, app):
        super().__init__(parent, fg_color="transparent")
        self.app = app
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(1, weight=1)
        PageHeader(self, "Cybersecurity Education",
                   "Ten short lessons on keyloggers: how they work, how they spread and how to defend against them."
                   ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 10))

        menu = ctk.CTkScrollableFrame(self, width=310, fg_color=COLORS["card"], corner_radius=12,
                                      border_width=1, border_color=COLORS["border"])
        menu.grid(row=1, column=0, sticky="ns", padx=(0, 12))
        self.buttons = []
        for index, (title, _) in enumerate(TOPICS):
            button = ctk.CTkButton(menu, text=title, anchor="w", height=34, font=font(12),
                                   fg_color="transparent", hover_color=COLORS["card_hover"],
                                   text_color=COLORS["text"], command=lambda i=index: self.show(i))
            button.pack(fill="x", pady=1)
            self.buttons.append(button)

        self.text = ctk.CTkTextbox(self, fg_color=COLORS["card"], text_color=COLORS["text"], wrap="word",
                                   border_width=1, border_color=COLORS["border"], font=font(14),
                                   corner_radius=12)
        self.text.grid(row=1, column=1, sticky="nsew")
        self.text.tag_config("title", foreground=COLORS["accent"], spacing3=10)
        self.text.tag_config("subhead", foreground=COLORS["accent"], spacing1=8, spacing3=2)
        self.text.tag_config("body", spacing3=6)
        self.text.tag_config("bullet", lmargin1=16, lmargin2=32, spacing3=4)
        self.show(0)

    def show(self, index):
        title, paragraphs = TOPICS[index]
        for i, button in enumerate(self.buttons):
            button.configure(fg_color=COLORS["accent_dark"] if i == index else "transparent")
        box = self.text
        box.configure(state="normal")
        box.delete("1.0", "end")
        box.insert("end", title + "\n", "title")
        for paragraph in paragraphs:
            if paragraph.startswith("•"):
                box.insert("end", paragraph + "\n", "bullet")
            elif paragraph in ("Hardware keyloggers", "Software keyloggers"):
                box.insert("end", paragraph + "\n", "subhead")
            else:
                box.insert("end", paragraph + "\n", "body")
        box.configure(state="disabled")

    def on_show(self):
        pass

    def on_hide(self):
        pass
