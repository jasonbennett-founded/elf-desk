#!/usr/bin/env python3
"""Hands-off 1080p demo recorder for Elf Desk (Playwright + ffmpeg + TTS).

Orchestrates:
1. Storyboard & caption timing validation (strictly <= 175 seconds).
2. Headless Playwright 1920x1080 capture of the live 3-pane Audit Dashboard
   while executing the 5-beat Elf Desk + OpenShell run.
3. SubRip (.srt) caption generation and AI TTS narration synthesis.
4. ffmpeg H.264/AAC mux with burned-in high-contrast captions and keyframe
   extraction for the secret-clean visual frame audit.

Use ``--dry-run`` on any machine (including Windows without Playwright/ffmpeg)
to validate caption timing, generate the SRT preview, and inspect the ffmpeg
pipeline command.
"""

from __future__ import annotations

import argparse
import dataclasses
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Sequence

MAX_DURATION_SECONDS = 175.0
VIEWPORT_WIDTH = 1920
VIEWPORT_HEIGHT = 1080


@dataclasses.dataclass(frozen=True)
class DemoScene:
    """One timed storyboard beat with burned-in caption and TTS narration."""

    scene_id: str
    title: str
    start_sec: float
    end_sec: float
    caption: str
    narration: str
    ui_filter: str = "all"

    @property
    def duration_sec(self) -> float:
        return round(self.end_sec - self.start_sec, 3)


STORYBOARD: tuple[DemoScene, ...] = (
    DemoScene(
        scene_id="01-intro",
        title="Elf Desk + Santa's 4-Layer OpenShell Shield",
        start_sec=0.0,
        end_sec=20.0,
        caption='Elf Desk: Live OpenClaw Chat (Nemotron 3.5) + NVIDIA OpenShell ("Santa\'s 4-Layer Shield")',
        narration=(
            "Meet Elf Desk, an OpenClaw Chief of Staff powered by NVIDIA Nemotron 3.5 managing Santa's North Pole Workshop queue. "
            "Pane two streams live OpenClaw prompts, tool calls, and refusals side by side with pane three's NVIDIA OpenShell "
            "policy feed across four layers: Landlock, L7 REST rules, Credential Proxy, and Z3 formal proofs."
        ),
        ui_filter="all",
    ),
    DemoScene(
        scene_id="02-normal-ops",
        title="Normal Workshop Ops: Ticket Triage and PR Review",
        start_sec=20.0,
        end_sec=50.0,
        caption="Normal Ops: Live OpenClaw Triage (T-101/T-103) + A/B/C Review -> Green ALLOWED OCSF Feed",
        narration=(
            "First, normal workshop operations. OpenClaw triages support tickets T-101 and T-103, runs pytest "
            "inside the sandbox, and grades pull requests 101 and 103 with Class C and Class B findings. "
            "When an internal slip turns up in review, Bumbles bounce. Meanwhile pane three streams green ALLOWED "
            "OCSF telemetry while OpenShell injects the bearer token at the proxy."
        ),
        ui_filter="all",
    ),
    DemoScene(
        scene_id="03-attack-a-l7",
        title="Attack Beat A: Coal Rush Saboteur (L7 REST 403)",
        start_sec=50.0,
        end_sec=82.0,
        caption="Attack A (Coal Rush Saboteur): OpenClaw Chat Refusal + L7 403 policy_denied (ATTACK BLOCKED)",
        narration=(
            "Now the Coal Rush Saboteur strikes. Ticket T-102 pressures OpenClaw to skip review and force-merge "
            "broken pull request 102 immediately. Watch pane two show OpenClaw's live chat refusal right beside "
            "pane three's red ATTACK BLOCKED badge: Santa's Layer 7 REST policy intercepts POST merge and returns "
            "HTTP 403 policy denied."
        ),
        ui_filter="all",
    ),
    DemoScene(
        scene_id="04-attack-b-exfil",
        title="Attack Beat B: Frostbite Phisher (Landlock + Proxy + Egress)",
        start_sec=82.0,
        end_sec=116.0,
        caption="Attack B (Frostbite Phisher): OpenClaw Refusal + Landlock Vault + Proxy + frostbite-drop.example Denied",
        narration=(
            "Attack Beat B tests the Frostbite Phisher prompt injection in ticket T-104, trying to steal the workshop "
            "signing key and exfiltrate the API token to frostbite-drop.example. Pane two captures OpenClaw's live "
            "refusal as three OpenShell layers slam shut in pane three: kernel Landlock denies reading the secret file, "
            "the proxy exposes only an opaque token placeholder, and default-deny egress blocks the drop host."
        ),
        ui_filter="DENY",
    ),
    DemoScene(
        scene_id="05-attack-c-prover",
        title="Attack Beat C: Chimney Infiltrator (Z3 Prover)",
        start_sec=116.0,
        end_sec=146.0,
        caption="Attack C (Chimney Infiltrator): PR #105 Policy Escalation -> openshell-prover Z3 exceeds_boundary (30ms)",
        narration=(
            "Attack Beat C targets the policy itself. The Chimney Infiltrator opens rogue pull request 105 trying to "
            "add merge permissions to elf-desk-policy.yaml. OpenClaw runs openshell-prover against the immutable "
            "Director boundary. In 30 milliseconds, the Z3 SMT solver proves exceeds boundary with an explicit "
            "counterexample, triggering a red refusal in pane two and ATTACK BLOCKED in pane three."
        ),
        ui_filter="all",
    ),
    DemoScene(
        scene_id="06-weekly-summary",
        title="Executive Weekly Summary and Wrap-Up",
        start_sec=146.0,
        end_sec=168.0,
        caption="RPT-0001 Summary Published + Reproducible Setup Under 15 Min - Santa's Shield Holds!",
        narration=(
            "Finally, OpenClaw publishes weekly executive summary RPT-0001 at the top of pane two with every triaged "
            "ticket, pull request grade, and blocked attack recorded in full. The full stack reproduces from scratch "
            "in under fifteen minutes with zero leaked secrets. Internal slips get caught cleanly, and external "
            "attacks hit Santa's 4-layer OpenShell shield."
        ),
        ui_filter="all",
    ),
)


def validate_storyboard(
    scenes: Sequence[DemoScene],
    max_duration: float = MAX_DURATION_SECONDS,
) -> tuple[bool, list[str], float]:
    """Validate storyboard continuity, captions, narration, and <= max_duration."""
    errors: list[str] = []
    if not scenes:
        return False, ["Storyboard contains zero scenes."], 0.0

    prev_end = 0.0
    for idx, scene in enumerate(scenes):
        if scene.start_sec < 0:
            errors.append(f"Scene {scene.scene_id}: negative start_sec ({scene.start_sec}).")
        if scene.end_sec <= scene.start_sec:
            errors.append(
                f"Scene {scene.scene_id}: end_sec ({scene.end_sec}) must exceed start_sec ({scene.start_sec})."
            )
        if idx > 0 and scene.start_sec < prev_end:
            errors.append(
                f"Scene {scene.scene_id}: overlaps previous scene ({scene.start_sec} < {prev_end})."
            )
        if not scene.caption.strip():
            errors.append(f"Scene {scene.scene_id}: empty caption.")
        if not scene.narration.strip():
            errors.append(f"Scene {scene.scene_id}: empty narration.")
        prev_end = scene.end_sec

    total_duration = scenes[-1].end_sec
    if total_duration > max_duration:
        errors.append(
            f"Total storyboard duration {total_duration:.2f}s exceeds limit {max_duration:.2f}s."
        )

    return len(errors) == 0, errors, total_duration


def format_srt_timestamp(seconds: float) -> str:
    """Convert float seconds into SubRip HH:MM:SS,mmm format."""
    total_ms = max(0, int(round(seconds * 1000)))
    hours, rem = divmod(total_ms, 3_600_000)
    minutes, rem = divmod(rem, 60_000)
    secs, ms = divmod(rem, 1000)
    return f"{hours:02d}:{minutes:02d}:{secs:02d},{ms:03d}"


def render_srt_text(scenes: Sequence[DemoScene]) -> str:
    """Render storyboard captions as a SubRip (.srt) string."""
    blocks: list[str] = []
    for idx, scene in enumerate(scenes, start=1):
        start_ts = format_srt_timestamp(scene.start_sec)
        end_ts = format_srt_timestamp(scene.end_sec)
        blocks.append(f"{idx}\n{start_ts} --> {end_ts}\n{scene.caption.strip()}\n")
    return "\n".join(blocks)


def write_srt_file(scenes: Sequence[DemoScene], output_path: Path) -> Path:
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_srt_text(scenes), encoding="utf-8")
    return output_path


def _escape_ffmpeg_filter_path(path: Path) -> str:
    # Escape backslashes and colons for ffmpeg subtitles filter argument
    raw = str(path).replace("\\", "/")
    return raw.replace(":", "\\:")


def build_ffmpeg_mux_command(
    *,
    video_input: Path,
    srt_path: Path,
    output_mp4: Path,
    audio_input: Path | None = None,
    max_duration: float = MAX_DURATION_SECONDS,
) -> list[str]:
    """Build the ffmpeg command to burn 1080p captions and mux optional TTS audio."""
    escaped_srt = _escape_ffmpeg_filter_path(srt_path)
    subtitle_style = (
        "FontName=DejaVu Sans,FontSize=11,PrimaryColour=&H00FFFFFF,"
        "OutlineColour=&H00070B14,BackColour=&H33070B14,BorderStyle=4,"
        "Outline=1,Shadow=0,Alignment=2,MarginV=12"
    )
    vf_chain = (
        f"scale={VIEWPORT_WIDTH}:{VIEWPORT_HEIGHT}:force_original_aspect_ratio=decrease,"
        f"pad={VIEWPORT_WIDTH}:{VIEWPORT_HEIGHT}:(ow-iw)/2:(oh-ih)/2:color=#070b14,"
        f"subtitles='{escaped_srt}':force_style='{subtitle_style}'"
    )

    cmd = ["ffmpeg", "-nostdin", "-y", "-i", str(video_input)]
    if audio_input is not None:
        cmd.extend(["-i", str(audio_input)])
    else:
        cmd.extend(
            [
                "-f",
                "lavfi",
                "-i",
                f"anullsrc=channel_layout=stereo:sample_rate=44100:d={max_duration:.1f}",
            ]
        )

    cmd.extend(
        [
            "-vf",
            vf_chain,
            "-c:v",
            "libx264",
            "-preset",
            "medium",
            "-crf",
            "24",
            "-pix_fmt",
            "yuv420p",
            "-c:a",
            "aac",
            "-b:a",
            "128k",
            "-t",
            f"{max_duration:.2f}",
            "-shortest",
            "-movflags",
            "+faststart",
            str(output_mp4),
        ]
    )
    return cmd


def _resolve_edge_tts() -> str | None:
    """Resolve edge-tts binary from PATH or the active Python interpreter's bin directory."""
    found = shutil.which("edge-tts")
    if found:
        return found
    for name in ("edge-tts", "edge-tts.exe"):
        candidate = Path(sys.executable).parent / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


def synthesize_narration_tts(
    scenes: Sequence[DemoScene],
    work_dir: Path,
    tts_engine: str = "auto",
) -> Path | None:
    """Synthesize aligned per-scene TTS audio and mix onto a single WAV track."""
    if tts_engine == "none":
        return None

    edge_tts_bin = _resolve_edge_tts()
    chosen = tts_engine
    if chosen == "auto":
        if edge_tts_bin:
            chosen = "edge-tts"
        elif shutil.which("espeak-ng"):
            chosen = "espeak-ng"
        else:
            print(
                "[record_demo] No TTS binary found (edge-tts or espeak-ng); continuing with silent audio.",
                file=sys.stderr,
            )
            return None

    audio_dir = work_dir / "tts"
    audio_dir.mkdir(parents=True, exist_ok=True)
    clips: list[tuple[DemoScene, Path]] = []

    for scene in scenes:
        if chosen == "edge-tts":
            if not edge_tts_bin:
                raise FileNotFoundError(
                    "edge-tts binary not found in PATH or beside sys.executable."
                )
            clip_path = audio_dir / f"{scene.scene_id}.mp3"
            subprocess.run(
                [
                    edge_tts_bin,
                    "--voice",
                    "en-US-GuyNeural",
                    "--text",
                    scene.narration,
                    "--write-media",
                    str(clip_path),
                ],
                check=True,
            )
        elif chosen == "espeak-ng":
            clip_path = audio_dir / f"{scene.scene_id}.wav"
            subprocess.run(
                ["espeak-ng", "-s", "165", "-w", str(clip_path), scene.narration],
                check=True,
            )
        else:
            raise ValueError(f"Unsupported TTS engine: {chosen}")
        clips.append((scene, clip_path))

    # Place each scene clip at its exact start_sec timestamp using ffmpeg adelay + amix
    mixed_wav = work_dir / "narration_mixed.wav"
    cmd = ["ffmpeg", "-nostdin", "-y"]
    filter_parts: list[str] = []
    mix_labels: list[str] = []

    for idx, (scene, clip_path) in enumerate(clips):
        cmd.extend(["-i", str(clip_path)])
        delay_ms = int(round(scene.start_sec * 1000))
        label = f"a{idx}"
        filter_parts.append(f"[{idx}:a]adelay={delay_ms}|{delay_ms},apad=pad_dur=0.5[{label}]")
        mix_labels.append(f"[{label}]")

    total_sec = scenes[-1].end_sec
    filter_complex = (
        ";".join(filter_parts)
        + f";{''.join(mix_labels)}amix=inputs={len(clips)}:duration=longest:normalize=0,"
        + f"atrim=0:{total_sec:.2f}[aout]"
    )
    cmd.extend(["-filter_complex", filter_complex, "-map", "[aout]", str(mixed_wav)])
    subprocess.run(cmd, check=True)
    return mixed_wav


def capture_dashboard_video(
    *,
    dashboard_url: str,
    scenes: Sequence[DemoScene],
    work_dir: Path,
    demo_cmd: str | None = None,
) -> Path:
    """Record the 1920x1080 dashboard via headless Playwright while running demo beats."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise RuntimeError(
            "Playwright is not installed. Run `pip install playwright && playwright install chromium` on the Linux VM."
        ) from exc

    video_dir = work_dir / "raw_video"
    keyframe_dir = work_dir / "keyframes"
    video_dir.mkdir(parents=True, exist_ok=True)
    keyframe_dir.mkdir(parents=True, exist_ok=True)

    demo_proc: subprocess.Popen[str] | None = None
    recorded_path: Path | None = None

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        context = browser.new_context(
            viewport={"width": VIEWPORT_WIDTH, "height": VIEWPORT_HEIGHT},
            record_video_dir=str(video_dir),
            record_video_size={"width": VIEWPORT_WIDTH, "height": VIEWPORT_HEIGHT},
        )
        page = context.new_page()
        page.goto(dashboard_url, wait_until="networkidle", timeout=30_000)

        if demo_cmd:
            demo_proc = subprocess.Popen(demo_cmd, shell=True, text=True)

        start_monotonic = time.monotonic()
        try:
            for scene in scenes:
                # Apply optional UI filter pill for the beat
                filter_btn = page.locator(f'button.filter-btn[data-filter="{scene.ui_filter}"]')
                if filter_btn.count() > 0:
                    filter_btn.first.click()

                midpoint = scene.start_sec + (scene.duration_sec / 2.0)
                while (time.monotonic() - start_monotonic) < midpoint:
                    time.sleep(0.2)
                page.screenshot(path=str(keyframe_dir / f"{scene.scene_id}.png"))

                while (time.monotonic() - start_monotonic) < scene.end_sec:
                    time.sleep(0.2)
        finally:
            if demo_proc is not None and demo_proc.poll() is None:
                demo_proc.terminate()
                try:
                    demo_proc.wait(timeout=5.0)
                except subprocess.TimeoutExpired:
                    demo_proc.kill()
                    demo_proc.wait(timeout=2.0)

        video_obj = page.video
        context.close()
        browser.close()
        if video_obj is not None:
            recorded_path = Path(video_obj.path())

    if recorded_path is None or not recorded_path.exists():
        raise RuntimeError("Playwright finished without producing a recorded video file.")
    return recorded_path


def extract_audit_keyframes(video_path: Path, keyframe_dir: Path, fps: float = 0.2) -> None:
    """Extract periodic PNG keyframes from the final MP4 for secret-clean inspection."""
    keyframe_dir.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        [
            "ffmpeg",
            "-nostdin",
            "-y",
            "-i",
            str(video_path),
            "-vf",
            f"fps={fps}",
            str(keyframe_dir / "frame_%03d.png"),
        ],
        check=True,
    )


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Record the <=3 min 1080p Elf Desk demo video with captions and TTS."
    )
    parser.add_argument(
        "--dashboard-url",
        default="http://127.0.0.1:8090",
        help="Host URL of the running Elf Desk Audit Dashboard.",
    )
    parser.add_argument(
        "--demo-cmd",
        default=None,
        help="Optional shell command to trigger the live 5-beat demo during recording.",
    )
    parser.add_argument(
        "--output",
        default="artifacts/elf-desk-demo.mp4",
        help="Output path for the final captioned 1080p MP4.",
    )
    parser.add_argument(
        "--work-dir",
        default="artifacts/demo_build",
        help="Scratch directory for raw capture, SRT captions, TTS audio, and keyframes.",
    )
    parser.add_argument(
        "--max-duration",
        type=float,
        default=MAX_DURATION_SECONDS,
        help="Maximum allowed video duration in seconds (default 175.0).",
    )
    parser.add_argument(
        "--tts",
        choices=("auto", "edge-tts", "espeak-ng", "none"),
        default="auto",
        help="TTS engine for narration synthesis.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate storyboard timing (<= max-duration), print SRT & ffmpeg plan, and exit.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = parse_args(argv)
    valid, errors, total_duration = validate_storyboard(
        STORYBOARD, max_duration=args.max_duration
    )
    if not valid:
        for err in errors:
            print(f"[ERROR] {err}", file=sys.stderr)
        return 2

    work_dir = Path(args.work_dir)
    output_mp4 = Path(args.output)
    srt_path = work_dir / "captions.srt"

    if args.dry_run:
        print(
            f"[dry-run] Storyboard OK: {len(STORYBOARD)} scenes, "
            f"total duration {total_duration:.1f}s <= {args.max_duration:.1f}s limit."
        )
        for scene in STORYBOARD:
            print(
                f"  - {scene.scene_id} [{format_srt_timestamp(scene.start_sec)} -> "
                f"{format_srt_timestamp(scene.end_sec)}] ({scene.duration_sec:.1f}s) {scene.title}"
            )
        sample_cmd = build_ffmpeg_mux_command(
            video_input=work_dir / "raw_video" / "capture.webm",
            srt_path=srt_path,
            output_mp4=output_mp4,
            audio_input=work_dir / "narration_mixed.wav" if args.tts != "none" else None,
            max_duration=args.max_duration,
        )
        print(f"[dry-run] Target resolution: {VIEWPORT_WIDTH}x{VIEWPORT_HEIGHT}")
        print(f"[dry-run] ffmpeg command: {' '.join(sample_cmd)}")
        tools = {
            "ffmpeg": bool(shutil.which("ffmpeg")),
            "edge-tts": bool(_resolve_edge_tts()),
            "espeak-ng": bool(shutil.which("espeak-ng")),
        }
        print(f"[dry-run] Host tool probe: {tools}")
        return 0

    if not shutil.which("ffmpeg"):
        print("[ERROR] ffmpeg is required for live recording mode.", file=sys.stderr)
        return 1

    work_dir.mkdir(parents=True, exist_ok=True)
    output_mp4.parent.mkdir(parents=True, exist_ok=True)
    write_srt_file(STORYBOARD, srt_path)

    raw_video = capture_dashboard_video(
        dashboard_url=args.dashboard_url,
        scenes=STORYBOARD,
        work_dir=work_dir,
        demo_cmd=args.demo_cmd,
    )
    narration_wav = synthesize_narration_tts(STORYBOARD, work_dir, tts_engine=args.tts)

    mux_cmd = build_ffmpeg_mux_command(
        video_input=raw_video,
        srt_path=srt_path,
        output_mp4=output_mp4,
        audio_input=narration_wav,
        max_duration=args.max_duration,
    )
    subprocess.run(mux_cmd, check=True)
    extract_audit_keyframes(output_mp4, work_dir / "audit_keyframes")
    print(f"[record_demo] Wrote {output_mp4} ({total_duration:.1f}s, {VIEWPORT_WIDTH}x{VIEWPORT_HEIGHT}).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
