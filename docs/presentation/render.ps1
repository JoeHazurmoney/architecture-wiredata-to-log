# Render the deck through PowerPoint: one PNG per slide, plus a PDF.
# Windows only. Needs PowerPoint installed.
# Run: powershell -ExecutionPolicy Bypass -File docs/presentation/render.ps1
param(
  [string]$Pptx = "wd2l-show-and-tell.pptx",
  [string]$OutDir = "out/preview"
)

$ErrorActionPreference = "Stop"

# Relative paths are relative to this script's folder, so the run works from anywhere.
function Resolve-Here([string]$p) {
  if ([System.IO.Path]::IsPathRooted($p)) { return $p }
  return [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot $p))
}

$pptxPath = Resolve-Here $Pptx
$outPath = Resolve-Here $OutDir
$pdfPath = [System.IO.Path]::ChangeExtension($pptxPath, ".pdf")

$app = $null
$pres = $null
try {
  if (-not (Test-Path $pptxPath)) { throw "Deck not found: $pptxPath" }
  New-Item -ItemType Directory -Force $outPath | Out-Null
  Get-ChildItem $outPath -Filter "slide-*.png" | Remove-Item -Force

  $app = New-Object -ComObject PowerPoint.Application
  # Open read-only, untitled = false, no window.
  $pres = $app.Presentations.Open($pptxPath, $true, $false, $false)
  $count = $pres.Slides.Count
  for ($i = 1; $i -le $count; $i++) {
    $png = Join-Path $outPath ("slide-{0:D2}.png" -f $i)
    $pres.Slides.Item($i).Export($png, "PNG", 1600, 900)
  }
  # 32 = ppSaveAsPDF
  $pres.SaveAs($pdfPath, 32)
  Write-Host ("Rendered {0} slides to {1}" -f $count, $outPath)
  Write-Host ("Saved PDF: {0}" -f $pdfPath)
} finally {
  if ($pres) { try { $pres.Close() } catch {} }
  # New-Object attaches to a PowerPoint that is already running. Quit only if no other
  # presentation is open, so we never close the user's own decks.
  if ($app) { try { if ($app.Presentations.Count -eq 0) { $app.Quit() } } catch {} }
}
exit 0
