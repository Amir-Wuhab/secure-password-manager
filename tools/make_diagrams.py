"""
make_diagrams.py
================
Generates the system design diagrams for the report using Graphviz.

Run with:
    python3 tools/make_diagrams.py

Produces, in docs/diagrams/:
    01_use_case.png        -- actors and system functions
    02_architecture.png    -- layered component view
    03_encryption_dfd.png  -- data flow for save (encryption)
    04_decryption_dfd.png  -- data flow for unlock (decryption)
    05_unlock_flowchart.png-- control flow of an unlock attempt
"""

from __future__ import annotations

import subprocess
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "docs" / "diagrams"
OUT.mkdir(parents=True, exist_ok=True)

INK = "#1b2430"
ACCENT = "#2f9e8f"
CRYPTO = "#c0504d"
STORE = "#e0a800"
LIGHT = "#f4f6f8"


USE_CASE = f"""
digraph UseCase {{
  rankdir=LR;
  bgcolor="white";
  node [fontname="Helvetica", fontsize=11];
  edge [fontname="Helvetica", fontsize=9, color="{INK}"];

  User [shape=box, style="rounded,filled", fillcolor="{INK}",
        fontcolor=white, label="User\\n(vault owner)", width=1.5];

  subgraph cluster_system {{
    label="Secure Password Manager";
    fontname="Helvetica"; fontsize=13; color="{ACCENT}";
    style=rounded; penwidth=2;

    UC1  [shape=ellipse, style=filled, fillcolor="{LIGHT}", label="Create vault"];
    UC2  [shape=ellipse, style=filled, fillcolor="{LIGHT}", label="Unlock vault"];
    UC3  [shape=ellipse, style=filled, fillcolor="{LIGHT}", label="Add credential"];
    UC4  [shape=ellipse, style=filled, fillcolor="{LIGHT}", label="View / search\\ncredential"];
    UC5  [shape=ellipse, style=filled, fillcolor="{LIGHT}", label="Update / delete\\ncredential"];
    UC6  [shape=ellipse, style=filled, fillcolor="{LIGHT}", label="Generate\\npassword"];
    UC7  [shape=ellipse, style=filled, fillcolor="{LIGHT}", label="Copy to\\nclipboard"];
    UC8  [shape=ellipse, style=filled, fillcolor="{LIGHT}", label="Audit vault\\nhealth"];
    UC9  [shape=ellipse, style=filled, fillcolor="{LIGHT}", label="Change master\\npassword"];
    UC10 [shape=ellipse, style=filled, fillcolor="{LIGHT}", label="Lock vault"];

    UC11 [shape=ellipse, style="filled,dashed", fillcolor="#fdecea",
          label="Derive key\\n(Argon2id)"];
    UC12 [shape=ellipse, style="filled,dashed", fillcolor="#fdecea",
          label="Encrypt vault\\n(AES-256-GCM)"];
    UC13 [shape=ellipse, style="filled,dashed", fillcolor="#fdecea",
          label="Verify integrity\\n(GCM tag)"];
    UC14 [shape=ellipse, style="filled,dashed", fillcolor="#fff8e1",
          label="Auto-lock on\\ninactivity"];
  }}

  User -> UC1; User -> UC2; User -> UC3; User -> UC4;
  User -> UC5; User -> UC6; User -> UC7; User -> UC8;
  User -> UC9; User -> UC10;

  UC1 -> UC11 [style=dashed, label="<<include>>"];
  UC2 -> UC11 [style=dashed, label="<<include>>"];
  UC2 -> UC13 [style=dashed, label="<<include>>"];
  UC3 -> UC12 [style=dashed, label="<<include>>"];
  UC5 -> UC12 [style=dashed, label="<<include>>"];
  UC9 -> UC11 [style=dashed, label="<<include>>"];
  UC9 -> UC12 [style=dashed, label="<<include>>"];
  UC2 -> UC14 [style=dashed, label="<<extend>>"];
}}
"""


ARCHITECTURE = f"""
digraph Architecture {{
  rankdir=TB;
  bgcolor="white";
  node [shape=box, style="rounded,filled", fontname="Helvetica", fontsize=11,
        fillcolor="{LIGHT}", color="{INK}"];
  edge [fontname="Helvetica", fontsize=9, color="{INK}"];
  compound=true;

  subgraph cluster_ui {{
    label="Presentation layer"; fontname="Helvetica"; fontsize=12;
    color="{ACCENT}"; style=rounded; penwidth=2;
    GUI [label="gui.py\\nTkinter desktop UI"];
    CLI [label="cli.py\\ncommand line + shell"];
  }}

  subgraph cluster_logic {{
    label="Application layer"; fontname="Helvetica"; fontsize=12;
    color="{ACCENT}"; style=rounded; penwidth=2;
    VAULT [label="vault.py\\nVault, Entry\\nCRUD - search - audit\\nauto-lock - atomic save"];
  }}

  subgraph cluster_crypto {{
    label="Cryptographic layer"; fontname="Helvetica"; fontsize=12;
    color="{CRYPTO}"; style=rounded; penwidth=2;
    CORE [label="crypto_core.py\\nderive_key - encrypt - decrypt\\ngenerate_password - entropy",
          fillcolor="#fdecea"];
  }}

  subgraph cluster_lib {{
    label="Library layer"; fontname="Helvetica"; fontsize=12;
    color="#888888"; style=rounded; penwidth=2;
    LIB [label="python cryptography\\nArgon2id - AES-256-GCM - PBKDF2", fillcolor="#eeeeee"];
    OS  [label="os.urandom / secrets\\nOS CSPRNG", fillcolor="#eeeeee"];
  }}

  DISK [shape=cylinder, label="vault.spm\\nencrypted JSON\\n(mode 0600)",
        fillcolor="#fff8e1", style="filled"];

  GUI   -> VAULT [label="Vault API only"];
  CLI   -> VAULT [label="Vault API only"];
  VAULT -> CORE  [label="key + AEAD ops"];
  CORE  -> LIB;
  CORE  -> OS    [label="salt, nonce,\\npassword bytes"];
  VAULT -> DISK  [label="save() / unlock()", dir=both];
}}
"""


ENCRYPT_DFD = f"""
digraph EncryptDFD {{
  rankdir=TB;
  bgcolor="white";
  node [fontname="Helvetica", fontsize=10];
  edge [fontname="Helvetica", fontsize=9, color="{INK}"];

  MP  [shape=box, style="rounded,filled", fillcolor="{INK}", fontcolor=white,
       label="Master\\npassword"];
  ENT [shape=box, style="rounded,filled", fillcolor="{INK}", fontcolor=white,
       label="Credential\\nentries"];

  SALT [shape=parallelogram, style=filled, fillcolor="#fff8e1",
        label="Random salt\\n(16 bytes)"];
  NONCE [shape=parallelogram, style=filled, fillcolor="#fff8e1",
         label="Fresh nonce\\n(12 bytes)"];

  KDF [shape=box, style=filled, fillcolor="#fdecea", color="{CRYPTO}", penwidth=2,
       label="Argon2id\\nt=3, m=64 MiB, p=4"];
  KEY [shape=parallelogram, style=filled, fillcolor="#fdecea",
       label="Master key\\n256 bits"];

  JSON [shape=box, style=filled, fillcolor="{LIGHT}", label="Serialise\\nto JSON"];
  HDR  [shape=parallelogram, style=filled, fillcolor="#e8f5f3",
        label="Header (AAD)\\nformat, version,\\ncipher, KDF params"];

  GCM [shape=box, style=filled, fillcolor="#fdecea", color="{CRYPTO}", penwidth=2,
       label="AES-256-GCM\\nencrypt"];
  CT  [shape=parallelogram, style=filled, fillcolor="#e8f5f3",
       label="Ciphertext\\n+ 128-bit tag"];

  FILE [shape=cylinder, style=filled, fillcolor="#fff8e1",
        label="vault.spm\\n(atomic write,\\nmode 0600)"];

  MP -> KDF;  SALT -> KDF;  KDF -> KEY;
  ENT -> JSON -> GCM;
  KEY -> GCM;  NONCE -> GCM;  HDR -> GCM [label="authenticated,\\nnot encrypted"];
  GCM -> CT -> FILE;
  HDR -> FILE [label="stored in clear", style=dashed];
  SALT -> HDR [style=dashed];
  NONCE -> FILE [style=dashed];
}}
"""


DECRYPT_DFD = f"""
digraph DecryptDFD {{
  rankdir=TB;
  bgcolor="white";
  node [fontname="Helvetica", fontsize=10];
  edge [fontname="Helvetica", fontsize=9, color="{INK}"];

  FILE [shape=cylinder, style=filled, fillcolor="#fff8e1", label="vault.spm"];
  MP   [shape=box, style="rounded,filled", fillcolor="{INK}", fontcolor=white,
        label="Master\\npassword"];

  PARSE [shape=box, style=filled, fillcolor="{LIGHT}",
         label="Parse header\\nvalidate format\\n+ version"];
  HDR   [shape=parallelogram, style=filled, fillcolor="#e8f5f3",
         label="Header (AAD)\\n+ salt, nonce"];
  CT    [shape=parallelogram, style=filled, fillcolor="#e8f5f3",
         label="Ciphertext\\n+ tag"];

  KDF [shape=box, style=filled, fillcolor="#fdecea", color="{CRYPTO}", penwidth=2,
       label="Argon2id\\n(params from header)"];
  KEY [shape=parallelogram, style=filled, fillcolor="#fdecea", label="Candidate key"];

  VERIFY [shape=diamond, style=filled, fillcolor="#fdecea", color="{CRYPTO}", penwidth=2,
          label="GCM tag\\nverifies?", height=1.1, width=1.8];

  FAIL [shape=box, style="rounded,filled", fillcolor="#f8d7da",
        label="AuthenticationError\\nno plaintext released\\n(wrong password OR\\ntampering -- not\\ndistinguished)"];
  OK   [shape=box, style="rounded,filled", fillcolor="#d4edda",
        label="Plaintext JSON\\n-> Entry objects\\nin memory only"];

  FILE -> PARSE;
  PARSE -> HDR;  PARSE -> CT;
  MP -> KDF;  HDR -> KDF [label="salt + cost params"];
  KDF -> KEY -> VERIFY;
  CT -> VERIFY;  HDR -> VERIFY [label="as AAD"];
  VERIFY -> FAIL [label="no"];
  VERIFY -> OK   [label="yes"];
}}
"""


UNLOCK_FLOW = f"""
digraph UnlockFlow {{
  rankdir=TB;
  bgcolor="white";
  node [fontname="Helvetica", fontsize=10, style=filled, fillcolor="{LIGHT}"];
  edge [fontname="Helvetica", fontsize=9, color="{INK}"];

  START [shape=oval, fillcolor="{INK}", fontcolor=white, label="Start"];
  EXIST [shape=diamond, label="Vault file\\nexists?", height=0.9, width=1.7];
  CREATE [shape=box, label="Prompt for new master password\\n+ confirmation\\nwarn if entropy < 60 bits"];
  NEWSALT [shape=box, fillcolor="#fdecea", label="Generate 16-byte salt\\nderive key (Argon2id)\\nwrite empty vault"];

  PROMPT [shape=box, label="Prompt for master password\\n(no echo)"];
  DERIVE [shape=box, fillcolor="#fdecea", label="Derive candidate key\\nusing salt + params\\nread from header"];
  DEC    [shape=diamond, fillcolor="#fdecea", label="AES-GCM\\ndecrypt +\\ntag verify", height=1.0, width=1.7];

  ATT [shape=diamond, label="Attempts\\n< 5 ?", height=0.9, width=1.5];
  DELAY [shape=box, fillcolor="#fff3cd", label="Exponential backoff\\n1s, 2s, 4s, 8s"];
  ABORT [shape=oval, fillcolor="#f8d7da", label="Abort"];

  LOAD [shape=box, fillcolor="#d4edda", label="Load entries into memory\\nstart auto-lock timer"];
  USE  [shape=box, label="User performs operations\\n(each refreshes the timer)"];
  IDLE [shape=diamond, label="Idle >\\n300 s ?", height=0.9, width=1.5];
  LOCK [shape=box, fillcolor="#fff3cd", label="Save if dirty\\nzeroise key\\nclear entries"];
  END  [shape=oval, fillcolor="{INK}", fontcolor=white, label="Locked"];

  START -> EXIST;
  EXIST -> CREATE [label="no"];
  CREATE -> NEWSALT -> LOAD;
  EXIST -> PROMPT [label="yes"];
  PROMPT -> DERIVE -> DEC;
  DEC -> ATT [label="fail"];
  ATT -> DELAY [label="yes"];
  DELAY -> PROMPT;
  ATT -> ABORT [label="no"];
  DEC -> LOAD [label="success"];
  LOAD -> USE;
  USE -> IDLE;
  IDLE -> USE [label="no"];
  IDLE -> LOCK [label="yes"];
  USE -> LOCK [label="user locks / exits", style=dashed];
  LOCK -> END;
}}
"""


DIAGRAMS = {
    "01_use_case": USE_CASE,
    "02_architecture": ARCHITECTURE,
    "03_encryption_dfd": ENCRYPT_DFD,
    "04_decryption_dfd": DECRYPT_DFD,
    "05_unlock_flowchart": UNLOCK_FLOW,
}


def main() -> int:
    for name, source in DIAGRAMS.items():
        dot_path = OUT / f"{name}.dot"
        dot_path.write_text(source, encoding="utf-8")
        for fmt in ("png", "svg"):
            subprocess.run(
                ["dot", f"-T{fmt}", "-Gdpi=150", str(dot_path),
                 "-o", str(OUT / f"{name}.{fmt}")],
                check=True,
            )
        print(f"  rendered {name}.png / .svg")
    print(f"\nDiagrams written to {OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
