Section: CS

QED Continued: Evaluation of Quantum Vulnerable Statically Linked Binaries

Kevin Tanquary

**Problem Statement:**

Quantum algorithms such as Shor’s \[1\] and Grover’s \[2\] algorithm have pointed to a future where historically competent cryptographic algorithms and protocols, if not outright broken, are significantly weakened. NIST has advised government and private companies to begin considering crypto agility in earnest and to plan to migrate to quantum safe crypto algorithms \[3\]. While experts debate the timetable for the emergence of a cryptographically relevant quantum computer (CRQC) \[4\], what is not in doubt is the need to categorize systems and devices on networks that use crypto algorithms and identify those considered vulnerable in a world with CRQCs. U.S. federal agencies are already required to inventory their cryptographic systems on this rationale. \[5\], \[6\].

While research and tools exist to evaluate the vulnerability of source code \[7\] and C executables that use dynamically loaded crypto-libraries \[8\], there exists a distinct gap to evaluate the quantum vulnerability of binaries that have statically linked crypto-libraries or binaries that have been optimized or stripped \[8\]\[9\]\[10\]. Kestrel, the closest contemporary work, detects the use of quantum-safe algorithms in stripped binaries, a complement to the problem we address \[11\].

**Solution Statement:**

The project builds and evaluates a tool (detector) that takes an ELF file as input and evaluates which quantum vulnerable cryptographic algorithms it uses. The detector fills a gap left by currently available tools such as QED \[8\] by evaluating binaries that have been statically linked stripped and/or optimized. The detector will be a set of python scripts that will run Ghidra headless mode and will look for cryptographic artifacts in statically linked binaries that survive optimization and stripping. Specifically, it will look for:

- Constant Tables – AES has a specific 256-byte substitution box (S-box), SHA-256 uses a fixed set of 64 round constants, ECC P-256 has a fixed curve order.

- Function Fingerprinting – Utilize Ghidra to compute the hash of each instruction a function executes and compare the results against a set of known hashes from OpenSSL. This will allow the detector to find asymmetric algorithms present that have no constant tables.

- Banners – Scan for any identifying string artifacts left by OpenSSL that remain after stripping and optimization.

- Reachability – The script(s) will generate a call graph and walk the call graph to determine which algorithms identified by constant table use, fingerprinting, and banner scans are used.

None of the four signals above are decisive alone. Constant table analysis will miss RSA. I anticipate that optimization will break function fingerprinting. A big challenge at this point will be reachability. I have limited experience with generating call graphs and will rely heavily on my experience in CS 6747. It is unknown if OpenSSL will present any additional challenges to reachability.

The deliverables for the project thus far:

- Benchmark corpus with known ground truth — A small group of programs written by myself that utilize a mix of six cryptographic algorithm families (RSA, ECC, DH, AES, SHA-2, TDEA), with at least one of the programs using no crypto at all. The programs will be compiled into binaries with a mix of options (optimized, non-optimized, dynamically linked, statically linked, symbol names kept, symbol names stripped). Proper functionality of each binary will be verified, and a ground truth file will be kept recording exactly which algorithms each binary uses. The corpus will be frozen by the timeline below ensuring later work evaluates on a stable target set. To project is scoped to use OpenSSL 3.5 and 3.3.1.

- Detector — Scripts for Ghidra’s headless mode that disassemble the binary and conduct static analysis to develop a CBOM for each binary listing algorithms used and parameters (key-length etc.) where recoverable. For binaries using statically linked libraries, I plan to deliver a CBOM for that binary that reports algorithms present and used and algorithms present but not used.

- Evaluation — Results tables comparing my detector against QED that evaluates the quantum vulnerability of dynamically linked binaries against the entirety of the corpus. Details on the results tables are provided below in Completed Tasks.

**Completed Tasks (Last 2 Week):**

- Submitted the project proposal on 30 August, then revised it in response to three comments. The revision adds sections on anticipated challenges, assumptions, and out-of-scope items. It explains how the benchmark corpus is designed to give a fair comparison against the existing tool (QED) and supports every substantive claim in the problem statement and motivation with a citation.

- Completed a review of published research on related tools (QED, QED-Lite, and ML_QD)\[8, 9, 10\] to confirm that the gap addressed by this project still exists. Reviewed published research on Kestrel \[11\], which detects the use of quantum safe algorithms in statically linked binaries to confirm that the gap addressed by this project still exists.

- Corrected my understanding of the threat model. HSM vendors protect firmware through encrypted distribution and firmware binaries are executed behind vendor specific secure boundaries. The proposal's assumptions abstract acquisition and extraction of these binaries as upstream problems \[15\].

- Started design of the benchmark corpus which will start with 15 small programs I will write, each using a known set of cryptographic algorithms from six families (RSA, elliptic-curve, Diffie-Hellman, AES, SHA-2, 3DES). These 15 programs will be compiled in 12 combinations of linking, optimization, and symbol stripping against OpenSSL 3.5, plus a smaller held-out set against OpenSSL 3.3.1. The purpose of the held-out set is to verify that the detector does not just work with OpenSSL 3.5.

- Drafted an initial set of tables that will reflect the results of the project:

  - Table 1 – Detection rate by tool and configuration. For each of the build configurations, what fraction of the crypto present did each tool find (detector and QED).

  - Table 2 – Survival by algorithm family. Reflects how my detector holds up for each algorithm family as the configurations (linking, optimization, and stripping) get more difficult.

  - Table 3 – False positives and precision. Reflects how often my detector reports an algorithm that the program does not use. This will be measured against a program containing no crypto and the ground-truth files.

  - Table 4 – Incidental detection. Reflects how much crypto was pulled in by the linker that the program never uses (“present but not called” to avoid being mistaken for a false positive).

  - Table 5 – Which detector signal caught the crypto. Reflects the signals fired (constant table, fingerprinting, banners, reachability) for each true positive.

  - Table 6 – Parameter recovery. Reflects parameters recovered (key length etc.) of each true positive (best effort only).

  - Table 7 – Primitive availability. Reflects a checklist to confirm all algorithms needed by benchmark corpus are available in the OpenSSL builds.

  - Table 8 – Held out results. Augmented version of table 1 to reflect my detector performance against binaries linked to OpenSSL 3.3.1

  - Table 9 – Cost. Reflects my detector and QED performance (time, memory needs) against each binary.

- Setup the analysis environment. I pulled in a Kali-Linux image and am running in Windows 11 Home WSL2. From previous classes I have found that Kali is very user friendly for performance. I then built 3 test versions of OpenSSL from source with different compiler settings. I recorded the versions and build options for reproducibility and placed all under version control on GitHub.

- I ran tests on the builds described above to confirm the viability of the detection approach before building the corpus. Findings so far:

  - Fixed lookup tables that identify AES, SHA-2, DES, and the P-256 curve survive compiler optimization and symbol stripping in a statically linked binary.

  - OpenSSL's hand-written assembly routines leave identifying text strings in the binary.

  - AES tables appear in two different byte orders depending on whether OpenSSL was built with its own implementation of AES or the assembly or with the portable C implementation.

  - Confirmed every algorithm the corpus needs can be obtained from a statically linked OpenSSL 3.5 build, with single DES requiring a non-default build option that I have documented.

- Produced a project timetable with concrete completion criteria for each phase (library builds, corpus generation, corpus freeze on 26 September, detector development in October, evaluation and final report in November) and a prioritized reading list tied to those phases.

**Tasks for the Next Project Report:**

- Submit Progress Report 1 with revised proposal this evening.

- Install QED and confirm it runs end to end on one test binary.

- Build the four OpenSSL library versions the corpus will link against (3.5 at three optimization levels, 3.3.1 at one), with the build recipe and checksums recorded so they can be rebuilt later. These builds are then frozen.

- Take a snapshot of the analysis machine after the builds so the environment can be restored if anything breaks.

- Experiment on function fingerprinting. Build a fingerprint database from one library build and measure how well it recognizes functions in a binary compiled at a different optimization level. This decides whether the detector needs one database or four.

- Write the 15 small test programs with a record of which algorithms each one uses.

- Write the generator that compiles those programs in all 12 build configurations, checks that each resulting binary runs correctly, and records the results.

- Build the signature data file the detector will use (the constant tables for AES in both byte orders, SHA-2, DES, and the P-256 curve).

**Questions I have or Issues I’m running into:**

- Will my current assessment environment (Kali-Linux on Windows 11 Home WSL2) be sufficient for this project?

- Will I be able to install QED in the analysis environment?

- Will I be able to pull the tarballs used to backup “snapshots” of my analysis environment and move them to another Windows machine and execute?

- Will OpenSSL “behave” with call graph analysis to establish reachability?

- Will call graph analysis be a hidden pitfall of time and effort?

**Methodology Paragraph Summary:**

The project will proceed in roughly six stages. Each stage produces an artifact that is frozen before the next stage begins to preserve project integrity and prevent later results from unduly influencing earlier inputs.

- OpenSSL Library Build - Libraries are built from source under a recorded recipe and their checksums committed.

- Corpus Build – The corpus programs are compiled against those libraries in combinations of linking, optimization, and stripping. Each binary is then run to confirm it works. A manifest list for the benchmark corpus will be built which, for every binary, records:

  - algorithms used

  - algorithms included by the linker but never called.

  - algorithms absent.

Once all binaries are built and hashed, the corpus is frozen and the OpenSSL 3.3.1 portion is set aside unexamined.

- Detector Build - The detector is developed against the OpenSSL 3.5 portion only, and will be developed and run in the following stages:

  - First Pass - analyze all binaries once, disassemble, extract and store pertinent artifacts.

  - Subsequent Passes – per signal (constant tables, fingerprinting, banner, reachability) analyze the stored artifacts of first pass.

  - Detector Freeze – the detector is frozen once previous two stages are complete.

- QED Build – run all binaries in the benchmark corpus against QED and record the results.

- Hold-Outs – Run detector and QED against the hold-out portion of the corpus.

- Consolidate Results – tables (as detailed above in Completed Tasks) will be populated with the inputs being the ground-truth manifest and the results from Detector Build and QED stages.

**Timeline:**

| **Week \#**            | **Description of Task**                                                                        | **Status**    |
|------------------------|------------------------------------------------------------------------------------------------|---------------|
| W1 (Aug 25 to Aug 31)  | Design the benchmark corpus (test programs, build configurations, ground-truth format)         | Completed     |
| W1                     | Define the results tables the evaluation will produce and their scoring rules                  | Completed     |
| W1                     | Set up the Linux analysis machine (Ghidra, compiler toolchain, version control)                | Completed     |
| W1                     | Build three test versions of OpenSSL with different compiler settings, with build records      | Completed     |
| W2 (Sep 1 to Sep 7)    | Experiment: confirm cryptographic constant tables survive optimization and stripping           | Completed     |
| W2                     | Experiment: confirm every needed algorithm is available from a statically linked OpenSSL build | Completed     |
| W2                     | Literature review: identify and retrieve the closest related work; confirm the research gap    | Completed     |
| W2                     | Create project timetable with completion criteria and a prioritized reading list               | Completed     |
| W2                     | Install QED (the comparison tool) and run it once end to end                                   | Not completed |
| W2                     | Experiment: test on how well function fingerprints match across optimization levels            | Not completed |
| W3 (Sep 8 to Sep 14)   | Build and freeze the four OpenSSL library versions                                             | Not completed |
| W3                     | Snapshot the analysis machine after the builds                                                 | Not completed |
| W4 (Sep 15 to Sep 21)  | Write the 15 test programs with ground-truth records                                           | Not completed |
| W4                     | Write the corpus generator                                                                     | Not completed |
| W4                     | Build the signature data file (constant tables for AES, SHA-2, DES, P-256)                     | Not completed |
| W5 (Sep 22 to Sep 28)  | Check existing open-source crypto rule sets for AES byte-order coverage                        | Not completed |
| W5                     | Record final pre-freeze design decisions                                                       | Not completed |
| W5                     | Build, verify, and hash all 240 binaries, freeze corpus (target Sep 26)                        | Not completed |
| W5                     | Seal the OpenSSL 3.3.1 held-out set                                                            | Not completed |
| W6 (Sep 29 to Oct 5)   | Corpus freeze hard deadline (Oct 3) if slipped, begin detector build                           | Not completed |
| W7 (Oct 6 to Oct 12)   | Detector build - constants and banner signals with cached analyses                             | Not completed |
| W8 (Oct 13 to Oct 19)  | Detector build - function fingerprint signal and reachability filter                           | Not completed |
| W9 (Oct 20 to Oct 26)  | Full run over the development binaries, refine signals and freeze detector                     | Not completed |
| W10 (Oct 27 to Nov 2)  | Run QED across the frozen corpus and record outcomes                                           | Not completed |
| W10                    | Run the held-out 3.3.1 set once                                                                | Not completed |
| W10                    | Generate all results tables                                                                    | Not completed |
| W11 (Nov 3 to Nov 9)   | Analyze results                                                                                | Not completed |
| W13 (Nov 17 to Nov 23) | Rebuild from a clean machine image to validate reproducibility and make repository public      | Not completed |

**Evaluation:**

A results table comparing my detector against QED that evaluates the quantum vulnerability of dynamically linked binaries against the entirety of the corpus. My initial plan is to report detection rate, false positives, and the present but unreachable rate described above. QED \[8\] is the published tool for the adjacent (dynamically linked) case, and its own conclusion names the statically linked case as unhandled future work. The benchmark corpus will include dynamically linked, unstripped configurations (analyzable by QED) alongside the static, stripped, and optimized configurations for which it was never designed. A comparison run only on the hard configurations would be rigged; running both tools across the full matrix shows where QED succeeds, where it degrades, and where the proposed detector extends coverage.

**Report Outline:**

\[Include an outline of your final report by <u>Progress Report 5</u>. This may expand as you finalize the report.\]

**AI Assistance Disclosure:**

In accordance with the course policy on generative AI, I disclose the following use of Claude (Anthropic) \[17\] during this reporting period.

*Content drafted with AI assistance and revised by me:* the Solution Statement, the Completed Tasks and Tasks for the Next Report lists, the Methodology Paragraph Summary, the Timeline table, and the table descriptions under Completed Tasks were first drafted by Claude from my project documents and then edited, reorganized, and rewritten by me. The Instructor Comment responses and new sections in the Project Proposal were drafted in the same way. The Problem Statement, Motivation, Deliverables, and Out of Scope text are my own writing from the original proposal, with revisions I made.

*Process use:* Claude was used for brainstorming and outlining, for synthesizing the related-work papers into the positioning stated in the proposal, for explaining technical concepts (Ghidra analysis, OpenSSL's provider architecture), and for reviewing drafts for clarity and consistency.

*Verification:* I verified every reference in this document against the source's front page or DOI record. All experiments were run by me on my own machine, all code and commands were written and executed by me, and all design decisions are my own.

*Documentation:* Each working session is recorded in a dated progress log in the project repository, and the chat transcripts are retained and available on request.

**References:**

\[1\] Shor, P. W. (1997). Polynomial-time algorithms for prime factorization and discrete logarithms on a quantum computer. *SIAM Journal on Computing, 26*(5), 1484–1509.

\[2\] Grover, L. K. (1996). A fast quantum mechanical algorithm for database search. *Proceedings of the 28th Annual ACM Symposium on Theory of Computing*, 212–219.

\[3\] Moody, D., Perlner, R., Regenscheid, A., Robinson, A., & Cooper, D. (2024). *Transition to post-quantum cryptography standards* (NIST IR 8547 ipd, initial public draft). National Institute of Standards and Technology.

\[4\] Mosca, M., & Piani, M. (2024). *Quantum threat timeline report 2024*. Global Risk Institute.

\[5\] Office of Management and Budget. (2022). *Migrating to post-quantum cryptography* (Memorandum M-23-02). Executive Office of the President.

\[6\] The White House. (2022). *National security memorandum on promoting United States leadership in quantum computing while mitigating risks to vulnerable cryptographic systems* (NSM-10).

\[7\] Näther, C., & Hirsch, E. (2026). *Hidden Ciphers and Where to Find Them: Static Discovery and Assessment of Cryptographic Assets in Software.*

\[8\] Rattanavipanon, N., Suaboot, J., & Werapun, W. (2025). A tool chain for assisting migration of software executables towards post-quantum cryptography. *IEEE Access, 13,* 4368–4380.

\[9\] Kim, H.-G., Lee, S.-W., Bang, J.-W., Kim, U.-J., Kang, H.-J., Kim, M.-S., & Seo, H.-J. (2026) *QED-Lite Lightweight Detection of Quantum-Vulnerable ELF Binaries via Cryptographic Library Version Fingerprinting*.

\[10\] Lee, S.-W., & Seo, H.-J. (2026) *ML-QED-Lite A Lightweight Machine Learning-Based Tool for Supporting Post-Quantum Cryptography Migration in Executable Binaries*.

\[11\] Junaid, M. (2026). *Static Detection of Post-Quantum Cryptographic Algorithms in Stripped Binaries for Digital Forensic Examination and Migration Assurance*.

\[12\] Ott, D., & Peikert, C. (2019). *Identifying research challenges in post quantum cryptography migration and cryptographic agility* (Computing Community Consortium workshop report).

\[13\] Hasan, K. F., Baee, M. A. R., Simpson, L., Islam, C., Rahman, Z., Armstrong, W., Gauravaram, P., & McKague, M. (2023). A Framework for Migrating to Post-Quantum Cryptography: Security Dependency Analysis and Case Studies. *IEEE Access, 11, 23427–23450*.

\[14\] Näther, C., Herzinger, D., Gazdag, S.-L., Steghöfer, J.-P., Daum, S., & Loebenberger, D. (2024). Migrating Software Systems towards Post-Quantum-Cryptography -- A Systematic Literature Review. *IEEE Access, 12, 1-21*.

\[15\] OWASP Foundation. (n.d.). *Firmware security testing methodology (FSTM)*.

\[16\] Meijer, C., Moonsamy, V., & Wetzels, J. (2021). Where’s Crypto? Automated identification and classification of proprietary cryptographic primitives in binary code. *Proceedings of the 30th USENIX Security Symposium*.

\[17\] Anthropic. (2026). *Claude* \[Large language model\]. <https://claude.ai>

**Appendix**

**QED Continued: Evaluation of Quantum Vulnerable Statically Linked Binaries**

**Kevin Tanquary, CS 6727 Cyber Security Practicum, Fall 2026, Instructor Comments and Revised Project Proposal**

Prepared with AI assistance (Claude, Anthropic \[17\]); see the AI Assistance Disclosure in the accompanying progress report for the specific sections affected. Content and decisions are the authors.

=========================================================================

**Instructor Comment 1 — anticipated challenges, obfuscated/packed code, assumptions.** I added an Anticipated Challenges section that treats static linking, stripping, optimization, hand-written assembly, and OpenSSL's provider dispatch as the corpus's measured dimensions rather than as risks. I added an Assumptions section to complement the Out-of-Scope section to provide further clarity and an Out-of-Scope item that excludes obfuscated, packed, and encrypted code. I corrected my own threat model after further researching vendor practice. Device firmware is protected by distribution encryption and tamper boundaries, not by obfuscating the analyzed binary. The corresponding assumption is stated in those terms.

**Instructor Comment 2 — what the corpus needs for a fair, compelling comparison.** The Evaluation section now better explains the comparison design. The corpus includes the dynamically linked, unstripped configurations QED was built to process along with static, stripped, and optimized configurations outside of QEDs scope. The results will show where QED succeeds, where it degrades, and where the new detector extends coverage. 

**Instructor Comment 3 — cite or produce evidence for claims.** Every substantive claim in the Problem Statement and Motivation now carries a citation, sixteen references in total. The gap claim in the second paragraph of the Problem Statement was tightened to "quantum vulnerability" and supported by QED's conclusion naming the static case as unhandled, plus QEDs two follow-on tools (QED-Lite and ML-QED). Kestrel is identified as a closely related tool to the detector that I aim to produce in that it identifies quantum safe algorithms used in static stripped binaries. 

======================================================================

**Problem Statement** — Quantum algorithms such as Shor’s \[1\] and Grover’s \[2\] algorithm have pointed to a future where historically competent cryptographic algorithms and protocols, if not outright broken, are significantly weakened. NIST has advised government and private companies to begin considering crypto agility in earnest and to plan to migrate to quantum safe crypto algorithms \[3\]. While experts debate the timetable for the emergence of a cryptographically relevant quantum computer (CRQC) \[4\], what is not in doubt is the need to categorize systems and devices on networks that use crypto algorithms and identify those considered vulnerable in a world with CRQCs. U.S. federal agencies are already required to inventory their cryptographic systems on this rationale. \[5\], \[6\].

While research and tools exist to evaluate the vulnerability of source code \[7\] and C executables that use dynamically loaded crypto-libraries \[8\], there exists a distinct gap to evaluate the quantum vulnerability of binaries that have statically linked crypto-libraries or binaries that have been optimized or stripped \[8\]\[9\]\[10\]. Kestrel, the closest contemporary work, detects the use of quantum-safe algorithms in stripped binaries, a complement to the problem we address \[11\].

**Motivation** — As organizations (governmental or private) assess their ability to preserve the confidentiality and integrity of sensitive information in a future where CRQCs are readily available, they will need tools that can scan systems, devices, and networks to develop a cryptographic bill of materials (CBOM). The CBOM is a document that details cryptographic protocols used and their meta-data (primitives, and algorithms). While this may seem trivial to software and firmware that is owned by the company conducting the assessment (assuming they have access to source code), supply chain risk management suggests that software and firmware used by contracted 3<sup>rd</sup> party companies should be considered as well. The organization may not have access to 3<sup>rd</sup> party source code, so a tool that can conduct an evaluation on binaries and executables without source code would be of interest.

Many federal organizations and financial companies (institutions) contract part of their crypto-operations to vendors of secure cryptographic devices (SCDs) such as hardware security modules (HSMs) and payment terminals. The institutions have dedicated teams that operate the devices purchased from these vendors to support business priorities. The vendors provide device support, maintenance, and user training. Device support and maintenance include software, middleware, and firmware the device needs to function properly of which the vendor typically provides no access to source code. The institutions assume the risk associated with the vendor provided devices and binaries and are limited to vendor provided documentation while the binaries’ completeness cannot be independently checked. To properly conduct supply chain risk management, institutions are obliged to survey the cryptography these devices use to operate \[12\]. The gap is widely stated \[13\] but, to my knowledge, nowhere measured \[14\]. A tool that produces a cryptographic inventory directly from the binaries an institution already possesses would give this obligation an independent, verifiable footing; supplying and evaluating that capability is the purpose of this project.

**Deliverables** —

1.  Benchmark corpus with known ground truth — A small group of programs written by myself that utilize a mix of six cryptographic algorithm families (RSA, ECC, DH, AES, SHA-2, TDEA), with at least one of the programs using no crypto at all. The programs will be compiled into binaries with a mix of options: optimized, and non-optimized; dynamically and statically linked; with symbol names kept and stripped. Every binary will be verified to function properly, and a ground truth file will be kept recording exactly which algorithms each binary uses. The corpus will be frozen on a date to be determined so that later work evaluates on a stable target set. To facilitate project scope, I plan to limit my use to OpenSSL.

2.  Detector — Scripts for Ghidra’s headless mode that disassemble the binary and conduct static analysis to develop a CBOM for each binary listing algorithms used and parameters (key-length etc.) where recoverable. For binaries using statically linked libraries, I plan to deliver a CBOM for that binary that reports algorithms present and used and algorithms present but unreachable (not used).

3.  Evaluation — A results table comparing my detector against QED that evaluates the quantum vulnerability of dynamically linked binaries against the entirety of the corpus. My initial plan is to report detection rate, false positives, and the present but unreachable rate described above. QED \[8\] is the published tool for the adjacent (dynamically linked) case, and its own conclusion names the statically linked case as unhandled future work. The benchmark corpus will include dynamically linked, unstripped configurations (analyzable by QED) alongside the static, stripped, and optimized configurations for which it was never designed. A comparison run only on the hard configurations would be rigged; running both tools across the full matrix shows where QED succeeds, where it degrades, and where the proposed detector extends coverage.

4.  Course Artifacts — Bi-weekly progress reports and videos staggered with bi-weekly feedback for members in my group along with a final presentation video and report. In addition to project discourse, I plan to include the corpus generator, detector, ground truth file, and raw results with my final report to enable work reproduction.

**Out of Scope** —

1.  Key-Length Recovery: Key-length recovery will be attempted and provided where possible but will be best effort only.

<!-- -->

5.  Detecting use of ML-KEM, ML-DSA or other NIST approved post quantum algorithms: The objective is to detect use of quantum vulnerable algorithms and protocols therefore detection of post quantum algorithms is out of scope.

6.  Other Crypto-Libraries: To scope the project, the work is limited to OpenSSL, one of the most popular and ubiquitous crypto-libraries today. Extending to wolfSSL, and mbedTLS is a natural next step.

7.  Dynamic Analysis: Running an instrumented binary would give reachability, but the binaries this project targets (terminal firmware, HSM middleware, and vendor components) generally cannot be executed without the hardware, licenses, and configuration they expect.

8.  Obfuscated, Packed, or Encrypted Code: The detector’s input is an analyzable ELF binary. Deliberate code obfuscation, runtime packing, and encrypted images are out of scope. Measuring detection robustness under deliberate obfuscation is a natural extension \[11\] but is not attempted here.

**Anticipated Challenges** — The benchmark corpus is designed as a controlled enumeration of the anticipated static-analysis challenges. Static linking removes the dynamic-symbol and PLT information that QED depends on for identification \[8\]; stripping removes symbol names; optimization and OpenSSL’s hand-written assembly implementations (CRYPTOGAMS) transform function bodies away from their reference forms and OpenSSL 3.x’s provider architecture dispatches through function-pointer tables, which limits the precision of call-graph reachability analysis. Instead of treating these as risks to be avoided, each appears as a corpus dimension (linkage, optimization level, symbol stripping) so that detection performance can be measured per-axis. The evaluation is intended to show where each signal degrades.

**Assumptions** — For scope and reproducibility we make the following necessary and valid assumptions:

1\. Inputs are ELF x86-64 binaries.

2\. Binaries under assessment are unpacked, unencrypted, and not deliberately obfuscated. This reflects the state of host software/middleware when installed, and the state of device firmware when furnished by the vendor under the support relationship or recovered by standard extraction. Acquisition and extraction are separate upstream problems outside this project’s scope \[15\].

3\. Analysis is conducted under licensing terms that permit it. The benchmark corpus is self-built therefore the evaluation is not subject to this requirement.

4\. Cryptographic functionality derives from OpenSSL. This is the known-library inventory problem, as distinct from unknown or proprietary-cipher discovery \[16\].

5\. Inputs are legitimate vendor binaries; adversarial concealment of functionality is the malware-analysis problem and a different literature.

**References**

Listed above
