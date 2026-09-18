/**
 * build_report.js
 * ---------------
 * Builds the formatted Word version of the technical report.
 *
 *   node tools/build_report.js
 */

const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, HeadingLevel, AlignmentType,
  Table, TableRow, TableCell, WidthType, ShadingType, BorderStyle,
  ImageRun, PageBreak, Footer, PageNumber, TableOfContents,
  LevelFormat, convertInchesToTwip, ExternalHyperlink,
} = require("docx");

const ROOT = path.resolve(__dirname, "..");
const OUT = process.argv[2] || path.join(ROOT, "Secure_Password_Manager_Report.docx");

const ACCENT = "1F7A6D";
const INK = "1B2430";
const MUTED = "5A6472";
const HEADER_BG = "E3F0EE";
const ALT_BG = "F5F7F8";

// A4 portrait, 1" margins -> 6.27in content width.
const CONTENT_W_DXA = convertInchesToTwip(6.27);
const MAX_IMG_W = 600;   // px
const MAX_IMG_H = 760;   // px

let figureNo = 0;
let tableNo = 0;

/* ------------------------------------------------------------------ */
/* helpers                                                             */
/* ------------------------------------------------------------------ */

function p(text, opts = {}) {
  return new Paragraph({
    spacing: { after: opts.after ?? 120, line: opts.line ?? 276 },
    alignment: opts.align,
    indent: opts.indent,
    children: [new TextRun({
      text,
      size: opts.size ?? 22,
      bold: opts.bold,
      italics: opts.italics,
      color: opts.color,
      font: opts.font,
    })],
  });
}

/** Paragraph built from [text, {bold/italics/code}] runs. */
function rich(runs, opts = {}) {
  return new Paragraph({
    spacing: { after: opts.after ?? 120, line: 276 },
    alignment: opts.align,
    children: runs.map(([text, o = {}]) => new TextRun({
      text,
      size: o.code ? 20 : 22,
      font: o.code ? "Consolas" : undefined,
      bold: o.bold,
      italics: o.italics,
      color: o.color,
    })),
  });
}

function h1(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_1,
    spacing: { before: 360, after: 200 },
    children: [new TextRun({ text, size: 32, bold: true, color: ACCENT })],
  });
}

function h2(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_2,
    spacing: { before: 280, after: 140 },
    children: [new TextRun({ text, size: 26, bold: true, color: INK })],
  });
}

function h3(text) {
  return new Paragraph({
    heading: HeadingLevel.HEADING_3,
    spacing: { before: 220, after: 120 },
    children: [new TextRun({ text, size: 23, bold: true, color: MUTED })],
  });
}

function bullet(text, level = 0) {
  return new Paragraph({
    numbering: { reference: "bullets", level },
    spacing: { after: 80, line: 276 },
    children: [new TextRun({ text, size: 22 })],
  });
}

function numbered(text) {
  return new Paragraph({
    numbering: { reference: "numbers", level: 0 },
    spacing: { after: 80, line: 276 },
    children: [new TextRun({ text, size: 22 })],
  });
}

/** Monospace code block with a light background. */
function code(lines) {
  return lines.map((line, i) => new Paragraph({
    spacing: { after: i === lines.length - 1 ? 160 : 0, line: 240 },
    shading: { type: ShadingType.CLEAR, fill: ALT_BG },
    indent: { left: 200 },
    children: [new TextRun({ text: line || " ", font: "Consolas", size: 18 })],
  }));
}

function caption(text) {
  return new Paragraph({
    spacing: { after: 240 },
    alignment: AlignmentType.CENTER,
    children: [new TextRun({ text, size: 19, italics: true, color: MUTED })],
  });
}

/** Blockquote-style callout for notes to the student. */
function note(text) {
  return new Paragraph({
    spacing: { before: 120, after: 200, line: 276 },
    indent: { left: 240 },
    border: { left: { style: BorderStyle.SINGLE, size: 18, color: ACCENT, space: 12 } },
    shading: { type: ShadingType.CLEAR, fill: ALT_BG },
    children: [new TextRun({ text, size: 21, italics: true, color: INK })],
  });
}

function cell(text, { bold, bg, width, align } = {}) {
  return new TableCell({
    width: { size: width, type: WidthType.DXA },
    shading: bg ? { type: ShadingType.CLEAR, fill: bg } : undefined,
    margins: { top: 80, bottom: 80, left: 120, right: 120 },
    children: [new Paragraph({
      spacing: { after: 0, line: 252 },
      alignment: align,
      children: [new TextRun({ text: String(text), size: 20, bold })],
    })],
  });
}

/**
 * Build a table. `widths` are fractions of the content width.
 * columnWidths on the table and width on every cell, both DXA.
 */
function table(headers, rows, fractions) {
  const widths = fractions.map(f => Math.round(CONTENT_W_DXA * f));
  const diff = CONTENT_W_DXA - widths.reduce((a, b) => a + b, 0);
  widths[0] += diff; // make them sum exactly

  return new Table({
    width: { size: CONTENT_W_DXA, type: WidthType.DXA },
    columnWidths: widths,
    borders: {
      top:    { style: BorderStyle.SINGLE, size: 4, color: "C9D2D8" },
      bottom: { style: BorderStyle.SINGLE, size: 4, color: "C9D2D8" },
      left:   { style: BorderStyle.SINGLE, size: 4, color: "C9D2D8" },
      right:  { style: BorderStyle.SINGLE, size: 4, color: "C9D2D8" },
      insideHorizontal: { style: BorderStyle.SINGLE, size: 2, color: "DDE4E8" },
      insideVertical:   { style: BorderStyle.SINGLE, size: 2, color: "DDE4E8" },
    },
    rows: [
      new TableRow({
        tableHeader: true,
        cantSplit: true,
        children: headers.map((h, i) =>
          cell(h, { bold: true, bg: HEADER_BG, width: widths[i] })),
      }),
      ...rows.map((r, ri) => new TableRow({
        cantSplit: true,
        children: r.map((c, i) =>
          cell(c, { width: widths[i], bg: ri % 2 ? ALT_BG : undefined })),
      })),
    ],
  });
}

function tableWithCaption(title, headers, rows, fractions) {
  tableNo += 1;
  return [
    table(headers, rows, fractions),
    caption(`Table ${tableNo}. ${title}`),
  ];
}

/** Read a PNG and scale it to fit the page, preserving aspect ratio. */
function imageDims(file) {
  const buf = fs.readFileSync(file);
  // PNG IHDR: width at byte 16, height at byte 20 (big-endian uint32)
  const w = buf.readUInt32BE(16);
  const h = buf.readUInt32BE(20);
  const scale = Math.min(MAX_IMG_W / w, MAX_IMG_H / h, 1);
  return { buf, width: Math.round(w * scale), height: Math.round(h * scale) };
}

function figure(file, title) {
  figureNo += 1;
  const { buf, width, height } = imageDims(file);
  return [
    new Paragraph({
      spacing: { before: 160, after: 80 },
      alignment: AlignmentType.CENTER,
      children: [new ImageRun({ data: buf, type: "png",
                                transformation: { width, height } })],
    }),
    caption(`Figure ${figureNo}. ${title}`),
  ];
}

const pageBreak = () => new Paragraph({ children: [new PageBreak()] });

/* ------------------------------------------------------------------ */
/* document content                                                    */
/* ------------------------------------------------------------------ */

const D = path.join(ROOT, "docs", "diagrams");
const S = path.join(ROOT, "docs", "screenshots");

const children = [];
const add = (...items) => items.flat().forEach(i => children.push(i));

/* ---- title page ---- */
add(
  new Paragraph({ spacing: { before: 1800, after: 0 }, children: [] }),
  new Paragraph({
    alignment: AlignmentType.CENTER,
    spacing: { after: 120 },
    children: [new TextRun({ text: "ALBUKHARY INTERNATIONAL UNIVERSITY",
                             size: 24, bold: true, color: ACCENT })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER,
    spacing: { after: 700 },
    children: [new TextRun({ text: "Cryptography Essential — Semester Project",
                             size: 22, color: MUTED })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER,
    spacing: { after: 160 },
    children: [new TextRun({
      text: "Secure Password Manager", size: 52, bold: true, color: INK })],
  }),
  new Paragraph({
    alignment: AlignmentType.CENTER,
    spacing: { after: 900 },
    children: [new TextRun({
      text: "A Zero-Knowledge Credential Vault Using Argon2id and AES-256-GCM",
      size: 26, color: MUTED })],
  }),
);

add(table(
  ["Field", "Detail"],
  [
    ["Student name", "[your name]"],
    ["Student ID", "[your ID]"],
    ["Course", "Cryptography Essential"],
    ["Assessment", "Individual Semester Project"],
    ["Course learning outcome", "CLO3"],
    ["Submission date", "[date]"],
  ],
  [0.35, 0.65],
));

add(
  new Paragraph({ spacing: { before: 700 }, children: [] }),
  note("How to use this document. The technical content, figures, measurements and analysis are derived from the working system and are accurate. The prose is a scaffold — rewrite it in your own voice before submitting. Passages marked [EXPAND] are deliberately thin because they need your own reading or judgement. Delete this box and every [EXPAND] marker before you hand in."),
  pageBreak(),
);

/* ---- table of contents ---- */
add(
  h1("Table of Contents"),
  new TableOfContents("Contents", { hyperlink: true, headingStyleRange: "1-3" }),
  p(""),
  note("To populate this table in Word: right-click it and choose Update Field, then Update entire table. It appears empty until you do."),
  pageBreak(),
);

/* ---- 1. Introduction ---- */
add(
  h1("1. Introduction"),
  h2("1.1 Background"),
  p("Password-based authentication remains the dominant access control mechanism on the web despite decades of documented weakness. The difficulty is structural rather than technical: secure passwords must be long, random and unique per site, and human memory cannot supply all three properties at once. Users resolve the conflict by reusing passwords, which converts a single breach at one service into compromise of every account sharing that credential — an attack known as credential stuffing."),
  p("A password manager resolves the conflict differently. The user memorises one strong master password; the manager stores the rest under encryption derived from it. The security of every stored credential then reduces to two things: the strength of the master password, and the correctness of the cryptographic construction protecting the vault."),
  p("This project implements such a system and, more importantly for a cryptography course, documents and tests the reasoning behind each cryptographic choice."),

  h2("1.2 Motivation"),
  note("[EXPAND] Write a paragraph on why you chose this topic. Something specific beats something general: a service you use, a breach you read about, or a password habit of your own you wanted to fix."),

  h2("1.3 Report structure"),
  note("[EXPAND] One short paragraph mapping the sections that follow. Write this last, once the rest is final."),
  pageBreak(),
);

/* ---- 2. Problem ---- */
add(
  h1("2. Problem Statement, Objectives and Scope"),
  h2("2.1 Problem statement"),
  p("Credentials stored in plaintext — in a notes application, a spreadsheet, a browser's unencrypted store, or on paper — are readable by anyone who obtains the file or the device. The problem this project addresses is:"),
  rich([["How can a set of credentials be stored on an untrusted local disk such that an attacker who obtains the file learns nothing about its contents, cannot modify it undetected, and cannot cheaply brute-force the protecting password?", { italics: true }]], { after: 160 }),
  p("Three sub-problems follow:"),
  numbered("Key material. A human-memorable password has far too little entropy to serve directly as a 256-bit key."),
  numbered("Integrity. Confidentiality alone is insufficient. An attacker who can modify ciphertext undetected can, under some constructions, manipulate the plaintext."),
  numbered("Operational exposure. A vault that is unlocked and left unattended, or a password sitting indefinitely on a shared clipboard, undermines the cryptography entirely."),

  h2("2.2 Objectives"),
  tableWithCaption("Project objectives.",
    ["#", "Objective"],
    [
      ["O1", "Derive a 256-bit key from a master password using a memory-hard KDF with published cost parameters"],
      ["O2", "Encrypt the vault with an authenticated cipher providing confidentiality and integrity in one construction"],
      ["O3", "Bind the cleartext file header cryptographically so its parameters cannot be downgraded"],
      ["O4", "Generate passwords from a cryptographically secure random source with configurable character classes"],
      ["O5", "Provide full credential lifecycle management (create, read, update, delete, search)"],
      ["O6", "Enforce operational controls: idle auto-lock, clipboard clearing, masked display, failed-attempt backoff"],
      ["O7", "Validate every security claim with an adversarial test, not merely a functional one"],
      ["O8", "Evaluate performance and document limitations honestly"],
    ],
    [0.09, 0.91]),

  h2("2.3 Security goals"),
  tableWithCaption("Security goals and the mechanism addressing each.",
    ["Goal", "Mechanism", "Where implemented"],
    [
      ["Confidentiality", "AES-256-GCM encryption of the entry payload", "crypto_core.encrypt"],
      ["Integrity", "128-bit GCM authentication tag", "crypto_core.decrypt"],
      ["Authenticity", "GCM tag over ciphertext and AAD", "vault.Vault._aad"],
      ["Key strength", "Argon2id, t=3, m=64 MiB, p=4", "crypto_core.derive_key"],
      ["Freshness", "Per-save random nonce; per-vault random salt", "crypto_core.encrypt"],
    ],
    [0.22, 0.48, 0.30]),
  p("Non-repudiation is explicitly not a goal. It requires asymmetric signatures and a notion of identity; a single-user local vault has neither. Stating this is part of scoping the project honestly."),

  h2("2.4 Scope"),
  rich([["In scope: ", { bold: true }], ["local single-user vault; symmetric encryption at rest; password generation and strength estimation; two user interfaces; vault health auditing; master password rotation; plaintext export and import for migration."]]),
  rich([["Out of scope: ", { bold: true }], ["network synchronisation; multi-user sharing; browser extension integration; two-factor authentication; hardware security module or TPM-backed key storage; breach-corpus lookups; mobile clients."]]),

  h2("2.5 Expected inputs and outputs"),
  tableWithCaption("Input and output for each principal operation.",
    ["Operation", "Input", "Output"],
    [
      ["Create vault", "Master password (min. 8 characters)", "Encrypted vault file, mode 0600"],
      ["Unlock", "Master password, vault file", "Entry objects in memory, or AuthenticationError"],
      ["Add entry", "Title, username, password, URL, notes, tags", "Updated encrypted vault file"],
      ["Generate", "Length, character-class flags", "Random password with entropy estimate"],
      ["Audit", "(unlocked vault)", "Lists of weak, reused and stale entries"],
    ],
    [0.20, 0.40, 0.40]),
  pageBreak(),
);

/* ---- 3. Literature ---- */
add(
  h1("3. Literature Review and Cryptographic Background"),

  h2("3.1 Why a password cannot be a key"),
  p("A 256-bit key drawn uniformly at random has 256 bits of entropy. A twelve-character password drawn from 72 printable characters has at most 12 × log₂(72) ≈ 74 bits, and real user-chosen passwords score far lower because they are not uniformly distributed. Hashing such a password with a fast function such as SHA-256 yields 256 bits of output but preserves the original entropy — the search space an attacker must cover is unchanged."),
  p("The response is a key derivation function designed to be expensive. If one guess costs the attacker c seconds instead of microseconds, the cost of an exhaustive search scales by the same factor. This does not create entropy; it raises the price of each guess."),

  h2("3.2 Evolution of password hashing"),
  note("[EXPAND] This is the core literature-review subsection and carries most of the 10%. Expand each paragraph below with your own reading and make sure every claim is cited."),
  rich([["PBKDF2 ", { bold: true }], ["(Kaliski, 2000; RFC 2898) applies a pseudorandom function iteratively. Its weakness is that it is compute-bound but not memory-bound: it uses negligible RAM, so an attacker can instantiate thousands of parallel cracking units on a GPU or ASIC at low marginal cost. OWASP currently recommends at least 600,000 iterations for PBKDF2-HMAC-SHA256 (OWASP, 2023)."]]),
  rich([["bcrypt ", { bold: true }], ["(Provos & Mazières, 1999) introduced modest memory use (4 KiB) via its Eksblowfish key schedule, which frustrates naive hardware parallelism but not determined attackers with modern FPGAs."]]),
  rich([["scrypt ", { bold: true }], ["(Percival, 2009; RFC 7914) was the first widely deployed memory-hard function. Memory-hardness means the function requires a large working set, and memory is expensive on parallel hardware in a way that arithmetic is not."]]),
  rich([["Argon2 ", { bold: true }], ["(Biryukov, Dinu & Khovratovich, 2016) won the Password Hashing Competition and is specified in RFC 9106. It comes in three variants:"]]),
  bullet("Argon2d — data-dependent memory access; maximum GPU resistance but vulnerable to side-channel analysis of the access pattern."),
  bullet("Argon2i — data-independent access; side-channel resistant but weaker against time–memory trade-off attacks."),
  bullet("Argon2id — a hybrid: the first half-pass runs in Argon2i mode, the remainder in Argon2d mode. RFC 9106 recommends Argon2id as the default."),
  p("This project uses Argon2id, because a password manager faces both threat classes: an attacker with the vault file (favouring Argon2d's GPU resistance) and potentially a co-resident process able to observe cache timing (favouring Argon2i's side-channel resistance). The hybrid addresses both."),
  p("Parameters chosen: t = 3 passes, m = 65536 KiB (64 MiB), p = 4 lanes. These follow RFC 9106's second recommended option and were tuned to cost a few hundred milliseconds on typical hardware — slow enough to make offline guessing expensive, fast enough that the interface stays responsive. Section 6.3 measures the actual cost."),

  h2("3.3 Why authenticated encryption"),
  p("Encryption alone provides confidentiality but says nothing about integrity. In an unauthenticated stream cipher or CTR-mode construction, flipping a ciphertext bit flips the corresponding plaintext bit. An attacker who knows the plaintext structure can therefore make targeted, undetectable modifications."),
  p("Historically this was addressed by encrypt-then-MAC, but composing primitives correctly is error-prone — the order matters, and getting it wrong (MAC-then-encrypt, as in early TLS) has produced real vulnerabilities such as padding oracle attacks."),
  p("AEAD (Authenticated Encryption with Associated Data) makes the composition a single primitive. AES-GCM (Dworkin, 2007; NIST SP 800-38D) combines AES in counter mode with GHASH authentication, producing ciphertext plus a 128-bit tag. Decryption verifies the tag before releasing any plaintext, so a wrong key or modified ciphertext raises an error rather than returning plausible-looking garbage."),
  p("GCM also accepts Additional Authenticated Data: input that is authenticated but not encrypted. This project uses AAD for the vault header — see Section 4.4, which is the design decision most worth examining."),

  h2("3.4 The nonce reuse problem in GCM"),
  p("GCM's principal operational hazard is nonce reuse. Encrypting two different plaintexts under the same key and nonce is catastrophic in two distinct ways:"),
  numbered("The keystream is identical, so C₁ ⊕ C₂ = P₁ ⊕ P₂ — the XOR of the two plaintexts leaks directly."),
  numbered("Worse, it permits recovery of the GHASH authentication subkey H, after which the attacker can forge arbitrary authenticated messages under that key (Joux, 2006). The integrity guarantee collapses entirely."),
  p("This project's design makes the hazard structurally avoidable: the whole vault is re-encrypted on every save with a freshly generated 96-bit nonce, and no partial in-place update is ever performed. Two tests enforce the property empirically."),
  p("The 96-bit nonce length is the GCM-optimal size; other lengths are hashed through GHASH first, costing performance and complicating the birthday-bound analysis."),

  h2("3.5 Randomness"),
  p("Cryptographic randomness must come from a CSPRNG. Python's random module is a Mersenne Twister: observing 624 consecutive 32-bit outputs allows complete reconstruction of the internal state and therefore prediction of all future output. It must never be used for keys, salts, nonces or passwords."),
  p("This project uses os.urandom and the secrets module, both of which draw from the operating system CSPRNG (getrandom(2) on Linux, BCryptGenRandom on Windows). Password generation additionally uses secrets.randbelow for a Fisher–Yates shuffle rather than modulo reduction, which would introduce a small bias toward lower-indexed characters."),

  h2("3.6 Related work"),
  note("[EXPAND] Compare against KeePass, Bitwarden and 1Password in two or three paragraphs. Useful angles: KeePass's KDBX4 format also uses Argon2 with AES or ChaCha20; Bitwarden's client-side encryption model and published security whitepaper; and the 2022 LastPass breach, where vault files were exfiltrated and weak master passwords became the entire attack surface — which is precisely the limitation documented in Section 8."),
  pageBreak(),
);

/* ---- 4. Design ---- */
add(
  h1("4. System Design"),

  h2("4.1 Architectural overview"),
  p("The system uses four layers with strictly one-directional dependencies."),
  figure(path.join(D, "02_architecture.png"), "Layered system architecture. Dependencies flow downward only."),
  tableWithCaption("Responsibility of each architectural layer.",
    ["Layer", "Module", "Responsibility"],
    [
      ["Presentation", "gui.py, cli.py", "User interaction only"],
      ["Application", "vault.py", "Vault lifecycle, CRUD, search, audit, persistence"],
      ["Cryptographic", "crypto_core.py", "All KDF, AEAD, randomness and entropy operations"],
      ["Library", "cryptography, os, secrets", "Vetted primitive implementations"],
    ],
    [0.20, 0.30, 0.50]),
  p("The constraint that matters: no cryptographic operation occurs outside crypto_core.py. The GUI and CLI talk only to Vault; Vault is the only caller of crypto_core. This confines the security-critical surface to roughly 350 lines, which is small enough to audit line by line — and small enough to defend in a viva."),

  h2("4.2 Use case model"),
  p("Ten user-facing use cases, with four cryptographic use cases drawn as <<include>> relationships (key derivation, encryption, integrity verification) and one <<extend>> (auto-lock, which occurs conditionally). Drawing the cryptographic operations as included use cases rather than hiding them in the implementation makes explicit that, for example, Change master password necessarily involves both re-derivation and re-encryption."),
  figure(path.join(D, "01_use_case.png"), "Use case diagram. Dashed ellipses are cryptographic operations included by the user-facing cases."),

  h2("4.3 Data flow"),
  p("The encryption path proceeds as follows:"),
  numbered("Generate a random 16-byte salt (new vaults only; existing vaults reuse the stored salt)."),
  numbered("Derive a 256-bit key: Argon2id(NFKD(master_password), salt, t=3, m=64 MiB, p=4)."),
  numbered("Serialise entries to canonical JSON."),
  numbered("Construct the header and serialise it deterministically as AAD."),
  numbered("Generate a fresh random 12-byte nonce."),
  numbered("AES-256-GCM.encrypt(key, nonce, payload, aad) produces ciphertext concatenated with the tag."),
  numbered("Write the header, nonce and ciphertext atomically at mode 0600."),
  figure(path.join(D, "03_encryption_dfd.png"), "Data flow during save (encryption). The header is stored in clear but authenticated as AAD."),
  p("The decryption path reverses this, with one critical property: the tag is verified before any plaintext is released, and a wrong password and a tampered file produce the same error. Distinguishing them would leak information to an attacker probing the file."),
  figure(path.join(D, "04_decryption_dfd.png"), "Data flow during unlock (decryption). Tag verification gates all plaintext release."),

  h2("4.4 Design decision: authenticating the header"),
  p("The header — format identifier, version, cipher name and KDF parameters — is stored in cleartext. It must be, since the parameters are needed to derive the key before anything can be decrypted."),
  p("Storing them openly is safe under Kerckhoffs's principle: a KDF's security rests on the secrecy of the password and the cost of the function, never on the secrecy of its parameters."),
  p("But storing them unauthenticated would not be safe. Consider an attacker who obtains the vault file and rewrites memory_cost from 65536 to 8 and time_cost from 3 to 1. The legitimate user's next unlock would derive a key using those cheap parameters. The attacker, having recorded the modification, now knows offline guessing against that file costs microseconds rather than hundreds of milliseconds — a downgrade of roughly five orders of magnitude."),
  p("Passing the header as AAD closes this. The tag covers the AAD, so any modification to the header invalidates it and decryption fails. Two implementation details are load-bearing:"),
  bullet("The serialisation must be deterministic (sort_keys=True, fixed separators). If the byte representation of the same logical header ever differed between write and read, every vault would fail to open."),
  bullet("The AAD must be constructed identically on both paths, which is why Vault._build_header is a single shared method."),
  p("Test test_kdf_downgrade_detected verifies this with valid-but-weakened parameters, which is the realistic attack. An earlier version of the test used values so small the library rejected them before AAD checking ever occurred — the test passed for the wrong reason and proved nothing."),

  h2("4.5 Control flow"),
  p("The unlock flowchart covers vault creation versus unlock, failed-attempt backoff (1 s, 2 s, 4 s, 8 s over five attempts), the idle auto-lock loop, and key zeroisation on lock."),
  figure(path.join(D, "05_unlock_flowchart.png"), "Control flow of vault creation, unlock, backoff and auto-lock."),

  h2("4.6 Key handling lifecycle"),
  tableWithCaption("State of key material at each stage of the vault lifecycle.",
    ["Stage", "State of key material"],
    [
      ["Before unlock", "Does not exist"],
      ["During unlock", "Derived from password and stored salt"],
      ["While unlocked", "Held in a bytearray in process memory only"],
      ["On save", "Used for encryption; never written"],
      ["On lock", "Overwritten with zeros via secure_wipe, reference dropped"],
      ["Master password", "Never stored, never logged, never written to disk"],
    ],
    [0.30, 0.70]),
  p("A bytearray rather than bytes is used specifically because it is mutable and can therefore be overwritten. Section 8 notes why this is best-effort."),
  pageBreak(),
);

/* ---- 5. Implementation ---- */
add(
  h1("5. Implementation"),

  h2("5.1 Environment"),
  tableWithCaption("Development environment.",
    ["Item", "Value"],
    [
      ["Language", "Python 3.12.3"],
      ["Cryptographic library", "cryptography 46.0.6"],
      ["GUI framework", "Tkinter (ttk, clam theme)"],
      ["Testing", "pytest 8.x"],
      ["Diagrams", "Graphviz 2.42"],
    ],
    [0.35, 0.65]),
  p("No cryptographic algorithm was implemented from scratch. This is a deliberate choice, not a shortcut: hand-rolled implementations of AES or Argon2 are a well-documented source of real-world vulnerabilities, particularly timing side channels. Understanding an algorithm and implementing it in production are different tasks, and the assessment asks for the former."),

  h2("5.2 Module summary"),
  tableWithCaption("Source modules and their size.",
    ["Module", "Lines", "Role"],
    [
      ["crypto_core.py", "430", "KDF, AEAD, generation, entropy"],
      ["vault.py", "577", "File format, CRUD, audit, auto-lock"],
      ["cli.py", "769", "Command line and interactive shell"],
      ["gui.py", "772", "Tkinter interface"],
      ["test_spm.py", "758", "106 tests"],
    ],
    [0.28, 0.14, 0.58]),

  h2("5.3 Key derivation"),
  code([
    "def derive_key(password, salt, params=None):",
    "    pwd = normalise_password(password)",
    "    kdf = Argon2id(",
    "        salt=salt,",
    "        length=KEY_LENGTH,          # 32 bytes = AES-256",
    "        iterations=params.time_cost,",
    "        lanes=params.parallelism,",
    "        memory_cost=params.memory_cost,",
    "    )",
    "    return kdf.derive(pwd)",
  ]),
  p("normalise_password applies Unicode NFKD normalisation before UTF-8 encoding. Without it, the same password typed on two keyboards — a precomposed é versus e plus a combining accent — produces two different byte strings, two different keys, and a user permanently locked out of their own vault. Test test_unicode_normalisation covers this."),

  h2("5.4 Authenticated encryption"),
  code([
    "def encrypt(key, plaintext, aad=b\"\"):",
    "    nonce = os.urandom(NONCE_LENGTH)      # fresh on EVERY call",
    "    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)",
    "    return nonce, ciphertext",
  ]),
  p("The nonce is generated inside encrypt rather than passed in by the caller. This is intentional API design: it makes nonce reuse impossible by construction rather than dependent on every caller remembering the rule."),

  h2("5.5 Atomic persistence"),
  code([
    "fd, tmp_path = tempfile.mkstemp(dir=str(self.path.parent), ...)",
    "with os.fdopen(fd, \"w\", encoding=\"utf-8\") as handle:",
    "    json.dump(document, handle, indent=2)",
    "    handle.flush()",
    "    os.fsync(handle.fileno())",
    "os.chmod(tmp_path, 0o600)",
    "os.replace(tmp_path, self.path)",
  ]),
  p("os.replace is atomic on POSIX and on Windows. The temp file is created in the same directory to guarantee the rename does not cross a filesystem boundary, which would make it non-atomic. A crash mid-write therefore leaves either the old vault or the new one — never a truncated file, which for an encrypted vault would be unrecoverable."),

  h2("5.6 Password generation"),
  code([
    "chars = [secrets.choice(pool) for pool in pools]   # one per class",
    "chars += [secrets.choice(alphabet)",
    "          for _ in range(length - len(pools))]",
    "for i in range(len(chars) - 1, 0, -1):             # Fisher-Yates",
    "    j = secrets.randbelow(i + 1)",
    "    chars[i], chars[j] = chars[j], chars[i]",
  ]),
  p("Guaranteeing one character per selected class satisfies common site composition rules. The shuffle then removes the positional predictability that guarantee would otherwise introduce — without it, the first four characters would always be lowercase, uppercase, digit, symbol in that order."),

  h2("5.7 Operational controls"),
  tableWithCaption("Operational security controls and their rationale.",
    ["Control", "Implementation", "Rationale"],
    [
      ["Idle auto-lock", "Vault.check_auto_lock, 300 s default", "An unattended unlocked vault is the largest practical risk"],
      ["Clipboard clearing", "15 s timer, both interfaces", "The clipboard is readable by every local process"],
      ["Masked display", "Explicit reveal toggle", "Shoulder-surfing"],
      ["Failed-attempt backoff", "1/2/4/8 s, five attempts", "Frustrates interactive guessing"],
      ["Search excludes passwords", "Vault.search", "Searching by password value would confirm a guess"],
      ["File permissions", "0600 on vault and exports", "Defence in depth"],
    ],
    [0.26, 0.34, 0.40]),
  p("The auto-lock check lives in Vault, not in the UI, so that both interfaces inherit it and neither can forget to implement it."),
  pageBreak(),
);

/* ---- 6. Testing ---- */
add(
  h1("6. Testing and Evaluation"),

  h2("6.1 Strategy"),
  p("106 tests across seven classes, structured to separate functional correctness from security properties."),
  tableWithCaption("Test suite composition. All 106 tests pass.",
    ["Class", "Tests", "Focus"],
    [
      ["TestKeyDerivation", "11", "Determinism, salt independence, avalanche, normalisation, cost"],
      ["TestAuthenticatedEncryption", "14", "Round-trip, nonce freshness, tamper rejection, AAD binding"],
      ["TestPasswordGenerator", "14", "Length, class coverage, uniqueness, distribution, entropy"],
      ["TestVaultLifecycle", "15", "Create, unlock, lock, persist, re-key, permissions"],
      ["TestEntryOperations", "21", "CRUD, search, duplicates, audit"],
      ["TestAttackScenarios", "12", "Adversarial — one test per security claim"],
      ["TestEdgeCases", "19", "Unicode, large fields, corruption, malformed headers"],
    ],
    [0.34, 0.12, 0.54]),

  h2("6.2 Adversarial testing"),
  p("Each test in TestAttackScenarios corresponds to a claim made elsewhere in this report. If one fails, the claim is false."),
  tableWithCaption("Simulated attacks and observed results.",
    ["Attack simulated", "Test", "Result"],
    [
      ["Read vault file for plaintext", "test_vault_file_contains_no_plaintext", "No title, username or password appears"],
      ["Recover master password from file", "test_master_password_not_written_to_disk", "Absent"],
      ["Flip one ciphertext bit", "test_bitflip_in_ciphertext_detected", "AuthenticationError"],
      ["Weaken stored KDF parameters", "test_kdf_downgrade_detected", "AuthenticationError"],
      ["Substitute the salt", "test_salt_substitution_detected", "AuthenticationError"],
      ["Substitute the nonce", "test_nonce_substitution_detected", "AuthenticationError"],
      ["Truncate the ciphertext", "test_truncation_detected", "AuthenticationError"],
      ["Splice ciphertext from another vault", "test_ciphertext_splicing_detected", "AuthenticationError"],
      ["Compare two vaults, same password", "test_two_vaults_same_password_differ_on_disk", "Files and salts differ"],
      ["Force nonce reuse over repeated saves", "test_repeated_saves_use_fresh_nonces", "10 of 10 unique"],
      ["Leave vault idle", "test_auto_lock_fires", "Locks after timeout"],
      ["Wrong password information leak", "test_wrong_password_reveals_nothing", "Same error, no entries loaded"],
    ],
    [0.34, 0.40, 0.26]),

  h2("6.3 Performance"),
  note("Measurement environment. These figures come from a single-core container, so p=4 parallelism was serialised. On a multi-core machine Argon2id will complete faster. Re-run tools/benchmark.py on your own hardware and replace these numbers before submitting."),
  h3("Key derivation cost"),
  tableWithCaption("Cost per derivation, measured over seven runs.",
    ["Function", "Time per derivation"],
    [
      ["Argon2id (t=3, m=64 MiB, p=4)", "152.9 ms (sd 7.8)"],
      ["PBKDF2-HMAC-SHA256 (600,000 iterations)", "104.7 ms (sd 3.3)"],
      ["Plain SHA-256 — not used", "0.0007 ms"],
    ],
    [0.60, 0.40]),
  p("Argon2id costs approximately 217,000 times more per guess than a bare SHA-256 hash. That multiplier is the entire justification for using a KDF. At roughly 6.5 guesses per second, an attacker manages about 0.57 million guesses per day per core — against a password with 60 or more bits of entropy, computationally hopeless. Against \"password123\", irrelevant. This is the point made in Section 8."),
  p("Note also that the memory cost matters more than the wall-clock time: PBKDF2 is only 1.5 times faster here, but it uses negligible RAM, so an attacker can run thousands of PBKDF2 instances in parallel on a GPU at a cost that 64 MiB per Argon2id instance makes prohibitive."),
  h3("AES-256-GCM throughput"),
  tableWithCaption("Encryption and decryption throughput by payload size.",
    ["Payload", "Encrypt", "Decrypt", "Rate"],
    [
      ["100 KB", "0.03 ms", "0.02 ms", "3,881 MB/s"],
      ["1 MB", "0.32 ms", "0.24 ms", "3,155 MB/s"],
      ["10 MB", "3.34 ms", "2.37 ms", "2,993 MB/s"],
    ],
    [0.25, 0.25, 0.25, 0.25]),
  p("Encryption is never the bottleneck. A realistic vault sits well under 100 KB, so the fixed KDF cost dominates completely."),
  h3("Vault scaling"),
  tableWithCaption("Operation time against entry count.",
    ["Entries", "File size", "Save", "Unlock", "Search"],
    [
      ["10", "4.9 KB", "0.6 ms", "145.8 ms", "0.007 ms"],
      ["100", "45.3 KB", "1.2 ms", "145.6 ms", "0.042 ms"],
      ["500", "226.0 KB", "4.3 ms", "156.3 ms", "0.207 ms"],
      ["1000", "452.0 KB", "7.1 ms", "168.9 ms", "0.395 ms"],
    ],
    [0.16, 0.22, 0.18, 0.22, 0.22]),
  p("Unlock time is essentially flat — dominated by Argon2id, not by entry count. Save and search grow linearly but remain negligible at realistic scales."),
  h3("Password generation"),
  p("18,725 passwords per second. Ten thousand generated passwords of length 20 yielded 10,000 unique values with no collisions, each estimated at 131.1 bits."),
  pageBreak(),

  h2("6.4 Functional evidence"),
  p("The following screenshots demonstrate the working system."),
  figure(path.join(S, "01_create_vault.png"), "Vault creation with live master-password strength feedback."),
  figure(path.join(S, "02_vault_unlocked.png"), "Populated vault. Weak entries are highlighted in red and the auto-lock countdown is visible top right."),
  figure(path.join(S, "03_entry_detail_revealed.png"), "Entry detail with the password revealed by explicit user action."),
  figure(path.join(S, "04_search_filter.png"), "Search filtering across titles, usernames, URLs and tags."),
  figure(path.join(S, "05_audit_report.png"), "Vault health report detecting password reuse across Netflix and Spotify."),
  figure(path.join(S, "06_new_entry_dialog.png"), "Add-entry dialog with the inline password generator."),
  figure(path.join(S, "07_locked.png"), "Locked state after an explicit lock."),

  h2("6.5 A defect found by testing"),
  p("Testing surfaced a genuine flaw worth reporting rather than quietly fixing."),
  p("The original strength estimator, password_entropy_bits, computes length × log₂(pool_size) from the character classes present. Applied to a six-word passphrase such as copper-velvet-basket-ribbon-candle-bronze, it reported approximately 258 bits."),
  p("That figure is wrong by a factor of about seven. The estimator assumes each character was chosen independently, which is false for a passphrase — the characters within a word are perfectly correlated. An attacker who knows the scheme searches the word list, not the character space. The true entropy is 6 × log₂(64) = 36 bits."),
  p("The fix was to add a separate function, passphrase_entropy_bits(n, N) = n × log₂(N), and have the interface report that figure for passphrases. The corrected output now reads \"Very weak, ~36 bits\", with a note that a full EFF 7,776-word list would give approximately 78 bits."),
  p("This also exposed a second, honest limitation: the built-in 64-word list is too small for real use. It is documented as a demonstration list in Section 8 rather than silently expanded."),
  pageBreak(),
);

/* ---- 7. Results ---- */
add(
  h1("7. Results and Discussion"),
  h2("7.1 Objectives met"),
  tableWithCaption("Objective status against supporting evidence.",
    ["Objective", "Status", "Evidence"],
    [
      ["O1 Memory-hard KDF", "Met", "§6.3; TestKeyDerivation"],
      ["O2 Authenticated encryption", "Met", "§6.2; TestAuthenticatedEncryption"],
      ["O3 Header binding", "Met", "test_kdf_downgrade_detected"],
      ["O4 CSPRNG generation", "Met", "TestPasswordGenerator"],
      ["O5 Credential lifecycle", "Met", "TestEntryOperations; §6.4 screenshots"],
      ["O6 Operational controls", "Met", "§5.7; test_auto_lock_fires"],
      ["O7 Adversarial validation", "Met", "§6.2, twelve attack tests"],
      ["O8 Performance and limits", "Met", "§6.3, §8"],
    ],
    [0.38, 0.14, 0.48]),

  h2("7.2 Discussion"),
  note("[EXPAND] This section carries marks for judgement rather than description. Develop the four points below in your own words."),
  bullet("The security of the whole system reduces to one variable the software cannot control: master password strength. Everything else is engineering around that irreducible dependency. The LastPass breach is the case study."),
  bullet("Authenticated encryption turned out to do more work than expected. It was selected for integrity, but the AAD facility solved a separate problem — parameter downgrade — that a confidentiality-only design would have left open."),
  bullet("There is a real usability–security tension in the KDF cost. Raising it improves resistance linearly but degrades every unlock. 150 ms was chosen as the point where the delay is perceptible but not obstructive."),
  bullet("The strength estimator defect (§6.5) illustrates that a security feature can itself be a vulnerability: a meter that overstates entropy actively encourages weak choices while appearing to do the opposite."),
  pageBreak(),
);

/* ---- 8. Limitations ---- */
add(
  h1("8. Limitations"),
  p("Stated plainly, because a security system whose limitations are undocumented is more dangerous than one with fewer features."),
  numbered("Master password strength is the single point of failure. Argon2id raises the cost per guess by roughly 217,000 times, but against a dictionary word that is still a search of a few million candidates. The 2022 LastPass breach demonstrated the consequence at scale: once vault files were exfiltrated, users with weak master passwords had no remaining protection."),
  numbered("The passphrase word list contains 64 words. Six words give 36 bits, not the approximately 78 bits a full EFF list (7,776 words) would give. It is a demonstration list and is labelled as such in the code."),
  numbered("password_entropy_bits is an upper bound only. It scores \"Password2024!\" highly despite its presence in every cracking dictionary. A production tool would use zxcvbn-style dictionary and pattern matching."),
  numbered("Memory zeroisation is best-effort. CPython may have copied key material during string handling, and the operating system may have paged it to swap. secure_wipe narrows the exposure window; it does not close it. A language with explicit memory control, or OS-level mlock, would be required for a real guarantee."),
  numbered("No protection while unlocked. A keylogger or a process able to read this process's memory defeats the system entirely. This is inherent to any software password manager."),
  numbered("Metadata leaks. File size reveals approximately how many entries exist, and modification time reveals when the vault was last used. Padding the plaintext to fixed-size buckets would mitigate the former."),
  numbered("No secure deletion of the superseded file. os.replace leaves the previous ciphertext potentially recoverable on journaling or copy-on-write filesystems, and on SSDs with wear levelling."),
  numbered("Clipboard exposure window. For up to 15 seconds the password is readable by any local process. Some platforms also sync clipboards across devices."),
  numbered("Single-device, no backup strategy. Losing the file loses everything; forgetting the master password loses everything. This is intrinsic to zero-knowledge design, not a defect, but users must understand it."),
  numbered("No breach-corpus checking. A password can score well on entropy and still appear in a public breach list."),
  pageBreak(),
);

/* ---- 9. Conclusion ---- */
add(
  h1("9. Conclusion and Future Work"),
  h2("9.1 Conclusion"),
  note("[EXPAND] Three or four paragraphs in your own voice. Cover: what was built; that the security claims were validated adversarially rather than merely asserted; the measured cost factor; and the central conclusion that cryptographic strength is bounded by the weakest link, which here is human password choice."),
  h2("9.2 Future work"),
  tableWithCaption("Proposed enhancements and their rationale.",
    ["Enhancement", "Rationale"],
    [
      ["Full EFF 7,776-word list", "Raises six-word passphrases from 36 to approximately 78 bits"],
      ["zxcvbn-style strength estimation", "Replaces an upper bound with a realistic estimate"],
      ["Have I Been Pwned k-anonymity lookup", "Detects breached passwords without transmitting them"],
      ["Argon2 parameter auto-calibration", "Targets a fixed wall-clock cost across varied hardware"],
      ["Plaintext padding", "Removes the entry-count metadata leak"],
      ["TOTP secret storage", "Consolidates the second authentication factor"],
      ["Encrypted backup with versioning", "Addresses the single-file failure mode"],
      ["Optional YubiKey or TPM-held key component", "Removes sole reliance on a memorised secret"],
    ],
    [0.42, 0.58]),
  pageBreak(),
);

/* ---- 10. References ---- */
const REFS = [
  "Biryukov, A., Dinu, D., & Khovratovich, D. (2016). Argon2: New generation of memory-hard functions for password hashing and other applications. 2016 IEEE European Symposium on Security and Privacy (EuroS&P), 292–302. https://doi.org/10.1109/EuroSP.2016.31",
  "Biryukov, A., Dinu, D., Khovratovich, D., & Josefsson, S. (2021). Argon2 memory-hard function for password hashing and proof-of-work applications (RFC 9106). Internet Engineering Task Force. https://doi.org/10.17487/RFC9106",
  "Dworkin, M. (2007). Recommendation for block cipher modes of operation: Galois/Counter Mode (GCM) and GMAC (NIST Special Publication 800-38D). National Institute of Standards and Technology. https://doi.org/10.6028/NIST.SP.800-38D",
  "Ferguson, N., Schneier, B., & Kohno, T. (2010). Cryptography engineering: Design principles and practical applications. Wiley.",
  "Joux, A. (2006). Authentication failures in NIST version of GCM. National Institute of Standards and Technology.",
  "Kaliski, B. (2000). PKCS #5: Password-Based Cryptography Specification version 2.0 (RFC 2898). Internet Engineering Task Force. https://doi.org/10.17487/RFC2898",
  "Katz, J., & Lindell, Y. (2020). Introduction to modern cryptography (3rd ed.). CRC Press.",
  "National Institute of Standards and Technology. (2023). Digital identity guidelines: Authentication and lifecycle management (NIST SP 800-63B). https://doi.org/10.6028/NIST.SP.800-63b",
  "Open Worldwide Application Security Project. (2023). Password storage cheat sheet. https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html",
  "Percival, C., & Josefsson, S. (2016). The scrypt password-based key derivation function (RFC 7914). Internet Engineering Task Force. https://doi.org/10.17487/RFC7914",
  "Provos, N., & Mazières, D. (1999). A future-adaptable password scheme. Proceedings of the 1999 USENIX Annual Technical Conference, 81–91.",
  "Python Cryptographic Authority. (2026). cryptography (Version 46.0.6) [Computer software]. https://cryptography.io",
  "Rogaway, P. (2002). Authenticated-encryption with associated-data. Proceedings of the 9th ACM Conference on Computer and Communications Security, 98–107. https://doi.org/10.1145/586110.586125",
];

add(
  h1("10. References"),
  note("Replace any reference you have not actually read. Verify every DOI and URL before submission, and confirm the APA 7 formatting your lecturer expects. Consider adding: a source on the 2022 LastPass breach if you discuss it; the Bitwarden or KeePass security whitepaper for Section 3.6; and Wheeler (2016) on zxcvbn if you discuss strength estimation."),
  REFS.map(r => new Paragraph({
    spacing: { after: 160, line: 276 },
    indent: { left: convertInchesToTwip(0.5), hanging: convertInchesToTwip(0.5) },
    children: [new TextRun({ text: r, size: 22 })],
  })),
  pageBreak(),
);

/* ---- 11. Appendices ---- */
add(
  h1("11. Appendices"),
  tableWithCaption("Appendix contents, supplied with the source archive.",
    ["Appendix", "Contents", "Location"],
    [
      ["A", "Full source code listing", "secure_password_manager/"],
      ["B", "Complete test output (106 tests)", "docs/test_results.txt"],
      ["C", "Benchmark output", "docs/benchmark_results.txt"],
      ["D", "Design diagrams (five figures)", "docs/diagrams/"],
      ["E", "GUI screenshots (seven figures)", "docs/screenshots/"],
      ["F", "Vault file format specification", "README.md"],
    ],
    [0.16, 0.50, 0.34]),

  h2("Appendix F. Vault file format"),
  code([
    "{",
    "  \"format\": \"SPM-VAULT\",",
    "  \"version\": 1,",
    "  \"cipher\": \"AES-256-GCM\",",
    "  \"kdf\": {",
    "    \"algorithm\": \"argon2id\",",
    "    \"salt\": \"<base64, 16 bytes>\",",
    "    \"time_cost\": 3,",
    "    \"memory_cost\": 65536,",
    "    \"parallelism\": 4,",
    "    \"iterations\": 600000",
    "  },",
    "  \"created_at\": \"2026-09-15T12:47:00+00:00\",",
    "  \"modified_at\": \"2026-09-15T12:50:03+00:00\",",
    "  \"nonce\": \"<base64, 12 bytes>\",",
    "  \"ciphertext\": \"<base64, payload + 128-bit tag>\"",
    "}",
  ]),
  p("The header is cleartext but authenticated as AAD. Storing KDF parameters openly is safe; authenticating them is what prevents a downgrade attack."),

  h2("Academic integrity statement"),
  p("This project was developed individually. Claude AI was used as permitted by the assessment brief. All cryptographic primitives come from the cryptography library, which is acknowledged in the references; no cryptographic algorithm was implemented from scratch."),
  note("[EXPAND] Check whether your lecturer requires a signed declaration, and add it here."),
);

/* ------------------------------------------------------------------ */

const doc = new Document({
  creator: "Secure Password Manager project",
  title: "Secure Password Manager — Technical Report",
  description: "Cryptography Essential semester project",
  numbering: {
    config: [
      {
        reference: "bullets",
        levels: [
          { level: 0, format: LevelFormat.BULLET, text: "\u2022",
            alignment: AlignmentType.LEFT,
            style: { paragraph: { indent: { left: 460, hanging: 260 } } } },
          { level: 1, format: LevelFormat.BULLET, text: "\u25E6",
            alignment: AlignmentType.LEFT,
            style: { paragraph: { indent: { left: 900, hanging: 260 } } } },
        ],
      },
      {
        reference: "numbers",
        levels: [
          { level: 0, format: LevelFormat.DECIMAL, text: "%1.",
            alignment: AlignmentType.LEFT,
            style: { paragraph: { indent: { left: 460, hanging: 260 } } } },
        ],
      },
    ],
  },
  styles: {
    default: {
      document: { run: { font: "Calibri", size: 22, color: "20262E" } },
    },
  },
  sections: [{
    properties: {
      page: { margin: { top: 1440, right: 1440, bottom: 1440, left: 1440 } },
    },
    footers: {
      default: new Footer({
        children: [new Paragraph({
          alignment: AlignmentType.CENTER,
          children: [
            new TextRun({ text: "Secure Password Manager — ", size: 18, color: MUTED }),
            new TextRun({ children: [PageNumber.CURRENT], size: 18, color: MUTED }),
          ],
        })],
      }),
    },
    children,
  }],
});

Packer.toBuffer(doc).then(buf => {
  fs.writeFileSync(OUT, buf);
  console.log(`Wrote ${OUT} (${(buf.length / 1024).toFixed(0)} KB)`);
  console.log(`  ${figureNo} figures, ${tableNo} tables`);
});
