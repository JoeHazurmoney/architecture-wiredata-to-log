# wd2l show-and-tell deck

This folder builds a 30-minute show-and-tell deck. It tells one story: how one log event crosses the one-way link, from a log server in Enclave 1 to the SIEM in Enclave 2.

The deck is for an engineering team. It sells the idea, not the detail: every event is delivered, or reported lost by number.

The deck has 36 slides:

- Slides 1 to 20 are the core talk, in four acts: why, how it works, follow one event, why it matters.
- Slide 21 is a divider.
- Slides 22 to 36 are the backup slides, B1 to B15. Each one backs up a core slide with proof. B11 is a glossary.

Two files come out of the build, and both are kept in Git:

- `wd2l-show-and-tell.pptx` is the deck.
- `wd2l-show-and-tell.pdf` is the same deck, saved by PowerPoint.

## Rebuild the deck

Run these from Git Bash, in the repo root. The code runs in a Docker container, not on your own Python.

```bash
bash docs/presentation/make.sh images   # crop the screenshots (only when crops.json changes)
bash docs/presentation/make.sh all      # build the pptx, then run the tests
```

The first run builds the container image. Use `make.sh --rebuild` if you change `requirements.txt`.

Then render the previews and the PDF. This needs Windows and PowerPoint:

```powershell
powershell -ExecutionPolicy Bypass -File docs/presentation/render.ps1
```

`render.ps1` opens the deck read-only and saves one PNG per slide in `out/preview/`. It also saves the PDF next to the pptx. If PowerPoint is already open with your own decks, the script leaves it running and closes only the deck it opened. Look at the PNGs before you commit. The `out/` folder is not tracked.

## Where the content lives

| File | What it holds |
| --- | --- |
| `deck/core.py` | The 20 core slides: headlines, bullets, speaker notes, layout. |
| `deck/backup.py` | The divider and the 15 backup slides. |
| `deck/diagrams.py` | Every diagram, drawn from native PowerPoint shapes. |
| `deck/primitives.py` | Shared pieces: bullets, images, terminal cards. |
| `deck/theme.py` | Colors, fonts, sizes and slide geometry. |
| `crops.json` | The list of screenshot crops, each with a note that says why. |
| `prepare_images.py` | Reads `crops.json` and writes the cropped PNGs to `img/`. |
| `build_deck.py` | Puts it all together and writes the pptx. |

## Speaker notes

Each slide's notes carry the voice track. They are what the presenter says, written in plain sentences, and they end with a one-line takeaway. Edit the notes in `core.py` and `backup.py`, not in PowerPoint. A rebuild replaces the whole file.

## Screenshots

The images come from a screenshots folder in the author's notes vault, which sits outside the repo. `make.sh images` mounts that folder read-only at `/vault` in the container. Set `VAULT_SHOTS` if your vault is somewhere else.

Each entry in `crops.json` names its source file, the crop box in source pixels and a note. An entry may also list a `blank` rectangle. That area is painted white before the crop, to hide a pop-up that floated over the text. The note says when this is used.

The cropped images are kept in `img/`, so a rebuild does not need the vault.

## Rules the tests enforce

`make.sh all` runs the tests after the build. They fail if a rule breaks.

- There are exactly 20 core slides, then a divider, then 15 backup slides.
- A headline has 12 words or fewer. A slide has 5 bullets or fewer, and each bullet has 9 words or fewer.
- Body text is at least 14 pt. Captions and terminal text are at least 12 pt.
- Every core slide has a visual: an image, a diagram or a terminal card.
- Core notes run 100 to 180 words, and 3,300 words in total. Backup notes run 40 to 120 words. Every note ends with a takeaway.
- No sentence in the notes has more than 30 words.
- A short list of banned words never appears in any slide or note.
- No text matches a secret pattern, such as a key or a token.
- Every shape stays inside the slide.
- Screenshots show at least 90 pixels per inch, so none is blurry. Backup screenshots show 260 or fewer, so their text stays readable.
- The cropped images are sharp enough, the `img/` folder stays under 15 MB, and every crop in `crops.json` has an image (and the reverse).
- The journey bar, the act labels and the slide numbers are right, and each backup slide points at the core slide it supports.

## Facts the deck uses

Every number and every screen comes from a real lab run. Nothing is mocked up, except slide 6, which is marked as an illustration. The runs are from 2026-12-08 (UTC), apart from slides B12 to B15.

Slides B12 and B13 come from a lab run captured on 2026-12-10. The screen on B13 shows times in the SIEM user's own time zone, not UTC.

Slides B14 and B15 come from a lab run on 2026-12-11 (UTC), the first run of [Accept a loss](../runbooks/accept-a-loss.md) on the lab hosts. The command and its output on B15 are copied from that run's terminal log. The gap count on B14 is from one of the two receivers.

- **The followed event** was typed on the lab's log server and searched for in the lab's SIEM. It is event 1685 of stream `121bed284fe32dbb`. It crossed the link in 5 ms.
- **The software lab runs** are `lab/run-lab.sh` with no options, with `--loss 1`, with `--receiver-outage`, with `--fault tap-down` and with `--files`. [Running the lab](../lab/running-the-lab.md) explains each one.
- **The packet layout and sizes** come from [the interface description](../design/interface-description.md).
- **The path through an aggregator** (slides B12 and B13) is the setup in [the log server guide](../deployment/log-server.md#an-aggregator-in-front-of-rsyslog). The source hosts were a Windows PC, `homepc`, and a Linux VM, `wd2l-recv`.
- **The six steps to production** follow [the architecture](../design/architecture.md) and [the network guide](../deployment/network.md).

The lab uses a virtual switch in place of a real tap and fiber. The deck says so on slides 4 and 12.

If a number changes, change it in `core.py` or `backup.py` and in the speaker notes together. A test checks some of them.
