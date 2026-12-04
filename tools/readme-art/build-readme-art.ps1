<#
.SYNOPSIS
  Rebuilds the README pictures in assets\readme and assets\screenshots, in English and Persian, light and dark.
.DESCRIPTION
  Pictures with words are drawn as HTML and photographed by headless Edge, so the text cannot move on a reader's PC.
  -Screens is a folder of app renders made with sample data: set REVIFOX_SCREENSHOT_DIR to it and run
  dotnet test tests\Revifox.App.Tests -c Release --filter "FullyQualifiedName~ShellRenderTests|FullyQualifiedName~HomeRedesignTests"
#>
param([Parameter(Mandatory)][string]$Screens)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$out = Join-Path $repo 'assets\readme'
$shotsOut = Join-Path $repo 'assets\screenshots'
$edge = "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe"
$work = Join-Path ([IO.Path]::GetTempPath()) ('revifox-art-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $out, $shotsOut, $work -Force | Out-Null

# ---------- app renders: fixed height, one set per language and theme ----------
function Save-Crop([string]$From, [string]$To, [int]$Width, [int]$Height) {
    $src = [Drawing.Bitmap]::new($From)
    $h = [Math]::Min($Height, $src.Height)
    $dst = $src.Clone([Drawing.Rectangle]::new(0, 0, [Math]::Min($Width, $src.Width), $h), $src.PixelFormat)
    $src.Dispose()
    $dst.Save($To, [Drawing.Imaging.ImageFormat]::Png)
    $dst.Dispose()
}
foreach ($lang in 'en', 'fa') {
    foreach ($theme in 'light', 'dark') {
        foreach ($screen in @{ n = 'home'; h = 880 }, @{ n = 'review'; h = 920 }, @{ n = 'timeline'; h = 880 }) {
            Save-Crop (Join-Path $Screens "m5-screen-$($screen.n)-$lang-$theme.png") (Join-Path $shotsOut "$($screen.n)-$lang-$theme.png") 1180 $screen.h
        }
    }
}

# ---------- words ----------
$text = @{
    en = @{
        dir = 'ltr'; eyebrow = 'REVIFOX · WINDOWS 11 x64'; title = 'Optimize with proof.'
        sub = 'See what slows your PC down, see what would change, and approve it first.'
        chips = 'Preview first', 'Undo what is reversible', 'No telemetry', 'English · فارسی'
        stageA = 'Sample data'; stageB = 'Nothing changes until you approve'
        installer = 'Download installer (MSI)'; portable = 'Portable ZIP: scan only'
        cards = @(
            , @('Health score', 'Built from what could be measured. What could not is marked, never guessed.')
            , @('Findings', 'Suggests a change only when it would move a measured number.')
            , @('Timeline', 'Shows when startup got slower, with restarts, installs and updates.')
            , @('Review first', 'See exactly what would change and whether it can be undone.')
            , @('Changes and Undo', 'A journal of what Revifox changed, with undo.')
            , @('English and Persian', 'Full right-to-left Persian, in simple or advanced view.')
        )
        flowTitle = 'Nothing happens behind your back'
        flow = @(@('Scan', 'reads only'), @('Findings', 'with evidence'), @('Preview', 'changes nothing'), @('You approve', 'one clear step'), @('Apply and Undo', 'journalled'))
        showA = @('Review before anything changes', 'Each change says if it can be undone.')
        showB = @('See when it got slower', 'A likely cause is labelled "suspected, not proven".')
        footer = 'Your PC, explained before it is changed.'; footerButton = 'Download latest'
    }
    fa = @{
        dir = 'rtl'; eyebrow = 'REVIFOX · WINDOWS 11 x64'; title = 'بهینه‌سازی با مدرک.'
        sub = 'ببینید چه چیزی رایانه را کند کرده، چه چیزی تغییر می‌کند، و اول تأیید کنید.'
        chips = 'اول پیش‌نمایش', 'بازگردانی تغییرهای برگشت‌پذیر', 'بدون تله‌متری', 'فارسی · English'
        stageA = 'داده‌ی نمونه'; stageB = 'تا تأیید نکنید چیزی تغییر نمی‌کند'
        installer = 'دانلود نصب‌کننده (MSI)'; portable = 'نسخهٔ قابل‌حمل: فقط پویش'
        cards = @(
            , @('امتیاز سلامت', 'فقط از چیزهایی که اندازه‌گیری شده‌اند. بقیه مشخص می‌شوند و حدس زده نمی‌شوند.')
            , @('یافته‌ها', 'فقط وقتی تغییری پیشنهاد می‌شود که یک عدد اندازه‌گیری‌شده را بهتر کند.')
            , @('خط زمان', 'نشان می‌دهد راه‌اندازی از کی کند شده، کنار نصب‌ها و به‌روزرسانی‌ها.')
            , @('مرور پیش از اعمال', 'دقیقاً ببینید چه تغییر می‌کند و آیا برگشت‌پذیر است.')
            , @('تغییرها و بازگردانی', 'دفترچه‌ای از کارهایی که Revifox انجام داده، همراه با بازگردانی.')
            , @('فارسی و انگلیسی', 'رابط کاملاً راست‌به‌چپ، با نمای ساده یا پیشرفته.')
        )
        flowTitle = 'هیچ کاری پنهان انجام نمی‌شود'
        flow = @(@('پویش', 'فقط خواندن'), @('یافته‌ها', 'همراه با دلیل'), @('پیش‌نمایش', 'بدون تغییر'), @('تأیید شما', 'یک قدم روشن'), @('اعمال و بازگردانی', 'با ثبت در دفترچه'))
        showA = @('مرور، پیش از هر تغییر', 'هر تغییر می‌گوید آیا برگشت‌پذیر است.')
        showB = @('ببینید از کی کند شد', 'علت احتمالی با برچسب «مشکوک، اثبات‌نشده» می‌آید.')
        footer = 'اول رایانه‌تان توضیح داده می‌شود، بعد تغییر می‌کند.'; footerButton = 'دانلود آخرین نسخه'
    }
}

# ---------- colours: the app's own tokens (Design\Tokens.*.xaml) ----------
$palette = @{
    light = '--bg:#ffffff;--card:#ffffff;--card2:#f6f8f9;--line:#d5dbe0;--text:#11161a;--muted:#3f4a53;--accent:#00607a;--on:#ffffff;--soft:#d6eaf0;--glow:rgba(0,150,190,.22);--good:#1b6e35;--warn:#8a5300;--shadow:rgba(16,48,64,.20)'
    dark  = '--bg:#0d1117;--card:#16191c;--card2:#1c2024;--line:#2b3136;--text:#eef1f3;--muted:#aeb5bb;--accent:#5fd0f0;--on:#04202b;--soft:#20333a;--glow:rgba(95,208,240,.28);--good:#8fd8a6;--warn:#f3b74f;--shadow:rgba(0,0,0,.55)'
}

function ConvertTo-FileUri([string]$Path) { ([Uri]$Path).AbsoluteUri }
function Format-Html([string]$s) { [Net.WebUtility]::HtmlEncode($s) }

function Save-Art([string]$Name, [int]$Width, [int]$Height, [string]$Theme, [hashtable]$T, [string]$Css, [string]$Body, [double]$Scale = 1.5) {
    $html = "<!doctype html><html dir='$($T.dir)'><head><meta charset='utf-8'><style>:root{$($palette[$Theme])}
*{box-sizing:border-box;margin:0;padding:0}html,body{width:${Width}px;height:${Height}px;overflow:hidden;background:transparent}
body{position:relative;font-family:'Segoe UI Variable Display','Segoe UI',Tahoma,sans-serif;color:var(--text)}$Css</style></head><body>$Body</body></html>"
    $page = Join-Path $work "$Name.html"
    $shot = Join-Path $work "$Name.png"
    [IO.File]::WriteAllText($page, $html, [Text.UTF8Encoding]::new($false))
    # The window is drawn larger than the art and cut back: headless Edge has a minimum window size.
    $arguments = '--headless=new', '--disable-gpu', '--hide-scrollbars', '--allow-file-access-from-files', "--user-data-dir=`"$work\profile`"",
        "--force-device-scale-factor=$Scale", '--default-background-color=00000000', "--window-size=$([Math]::Max($Width, 600)),$($Height + 200)",
        "--screenshot=`"$shot`"", "`"$(ConvertTo-FileUri $page)`""
    Start-Process -FilePath $edge -ArgumentList $arguments -Wait -WindowStyle Hidden
    if (-not (Test-Path -LiteralPath $shot)) { throw "Edge made no picture for $Name" }
    $w = [int]($Width * $Scale); $h = [int]($Height * $Scale)
    $src = [Drawing.Bitmap]::new($shot)
    $x = if ($T.dir -eq 'rtl') { $src.Width - $w } else { 0 }
    $dst = $src.Clone([Drawing.Rectangle]::new($x, 0, $w, $h), $src.PixelFormat)
    $src.Dispose()
    $dst.Save((Join-Path $out "$Name.png"), [Drawing.Imaging.ImageFormat]::Png)
    $dst.Dispose()
}

$mark = ConvertTo-FileUri (Join-Path $repo 'assets\branding\revifox-mark.png')

foreach ($lang in 'en', 'fa') {
    $t = $text[$lang]
    $flip = if ($lang -eq 'fa') { -1 } else { 1 }
    foreach ($theme in 'light', 'dark') {
        $id = "$lang-$theme"
        $screen = { param($n) ConvertTo-FileUri (Join-Path $shotsOut "$n-$id.png") }

        # Hero: the fox on a tilted tile, the promise, four chips.
        $chips = ($t.chips | ForEach-Object { "<span>$(Format-Html $_)</span>" }) -join ''
        Save-Art "hero-$id" 1000 420 $theme $t @"
.hero{position:absolute;inset:0;border-radius:28px;overflow:hidden;border:1.5px solid var(--line);
background:radial-gradient(620px 360px at 82% 30%,var(--glow),transparent 70%),radial-gradient(500px 300px at 8% 100%,var(--glow),transparent 70%),var(--card2)}
.floor{position:absolute;left:-200px;right:-200px;bottom:-190px;height:330px;transform:perspective(420px) rotateX(62deg);
background:linear-gradient(var(--line) 1px,transparent 1px) 0 0/40px 40px,linear-gradient(90deg,var(--line) 1px,transparent 1px) 0 0/40px 40px;
-webkit-mask:linear-gradient(transparent,#000 60%)}
.copy{position:absolute;inset-inline-start:52px;top:52px;width:590px}
.eyebrow{font-size:18px;font-weight:700;letter-spacing:.14em;color:var(--accent);direction:ltr;text-align:start;unicode-bidi:plaintext}
h1{font-size:58px;line-height:1.15;margin:16px 0 14px;font-weight:800}
p{font-size:23px;line-height:1.5;color:var(--muted)}
.chips{position:absolute;inset-inline-start:52px;bottom:24px;display:flex;gap:12px}
.chips span{font-size:18px;font-weight:600;padding:10px 18px;border-radius:999px;background:var(--card);border:1.5px solid var(--line);box-shadow:0 10px 22px var(--shadow);white-space:nowrap}
.tile{position:absolute;inset-inline-end:58px;top:62px;width:250px;height:250px;border-radius:52px;
transform:perspective(900px) rotateY($(-18 * $flip)deg) rotateX(10deg);box-shadow:$(30 * $flip)px 40px 60px var(--shadow),0 0 60px var(--glow)}
.tile img{width:100%;height:100%;border-radius:52px;display:block}
"@ "<div class='hero'><div class='floor'></div><div class='copy'><div class='eyebrow'>$($t.eyebrow)</div><h1>$(Format-Html $t.title)</h1><p>$(Format-Html $t.sub)</p></div><div class='tile'><img src='$mark'></div><div class='chips'>$chips</div></div>"

        # Stage: two real app windows standing in 3D.
        Save-Art "stage-$id" 1000 640 $theme $t @"
.scene{position:absolute;inset:0;perspective:1700px;direction:ltr}
.win{position:absolute;border-radius:16px;overflow:hidden;border:1.5px solid var(--line);box-shadow:0 40px 70px var(--shadow);background:var(--card)}
.win img{display:block;width:100%}
.back{width:540px;top:30px;$(if ($flip -gt 0) { 'right:24px' } else { 'left:24px' });transform:rotateY($(-24 * $flip)deg) rotateX(7deg) translateZ(-140px);opacity:.92}
.front{width:690px;top:62px;$(if ($flip -gt 0) { 'left:44px' } else { 'right:44px' });transform:rotateY($(15 * $flip)deg) rotateX(6deg)}
.chip{position:absolute;font-size:20px;font-weight:700;padding:12px 20px;border-radius:999px;background:var(--card);border:1.5px solid var(--accent);color:var(--text);box-shadow:0 18px 34px var(--shadow);direction:$($t.dir)}
.a{top:26px;$(if ($flip -gt 0) { 'left:30px' } else { 'right:30px' })}
.b{bottom:24px;$(if ($flip -gt 0) { 'right:30px' } else { 'left:30px' });background:var(--accent);color:var(--on)}
"@ "<div class='scene'><div class='win back'><img src='$(& $screen 'review')'></div><div class='win front'><img src='$(& $screen 'home')'></div><div class='chip a'>$(Format-Html $t.stageA)</div><div class='chip b'>$(Format-Html $t.stageB)</div></div>"

        # Download buttons.
        foreach ($button in @{ n = 'installer'; solid = $true }, @{ n = 'portable'; solid = $false }) {
            $face = if ($button.solid) { 'background:linear-gradient(180deg,var(--accent),var(--accent));color:var(--on)' } else { 'background:var(--card2);color:var(--text);border:1.5px solid var(--line)' }
            Save-Art "cta-$($button.n)-$id" 320 68 $theme $t ".b{position:absolute;left:6px;right:6px;top:2px;height:56px;border-radius:16px;display:flex;align-items:center;justify-content:center;font-size:19px;font-weight:700;box-shadow:0 5px 0 var(--soft),0 8px 14px var(--shadow);$face}" "<div class='b'>$(Format-Html $t[$button.n])</div>" 2
        }

        # Features: raised cards.
        $cards = ($t.cards | ForEach-Object { $i = 0 } { $i++; "<div class='card'><i>$i</i><h3>$(Format-Html $_[0])</h3><p>$(Format-Html $_[1])</p></div>" }) -join ''
        Save-Art "features-$id" 1000 470 $theme $t @"
.grid{position:absolute;inset:8px 8px 20px;display:grid;grid-template-columns:repeat(3,1fr);grid-template-rows:1fr 1fr;gap:18px}
.card{border-radius:22px;padding:22px 24px;background:linear-gradient(160deg,var(--card),var(--card2));border:1.5px solid var(--line);box-shadow:0 7px 0 var(--soft),0 14px 24px var(--shadow)}
i{display:flex;width:40px;height:40px;border-radius:12px;align-items:center;justify-content:center;font-style:normal;font-weight:800;font-size:19px;background:var(--accent);color:var(--on);box-shadow:0 6px 14px var(--glow)}
h3{font-size:24px;margin:14px 0 8px}p{font-size:18px;line-height:1.5;color:var(--muted)}
"@ "<div class='grid'>$cards</div>"

        # Flow: five steps rising like stairs.
        $steps = ($t.flow | ForEach-Object { $i = 0 } { "<div class='step' style='margin-top:$(64 - 16 * $i)px'><b>$(Format-Html $_[0])</b><small>$(Format-Html $_[1])</small></div>"; $i++ }) -join ''
        Save-Art "flow-$id" 1000 300 $theme $t @"
h2{position:absolute;inset-inline-start:12px;top:6px;font-size:27px}
.row{position:absolute;left:8px;right:8px;top:62px;display:flex;gap:14px;align-items:flex-start}
.step{flex:1;height:150px;border-radius:20px;padding:20px 14px;text-align:center;background:linear-gradient(170deg,var(--card),var(--card2));border:1.5px solid var(--line);border-top:5px solid var(--accent);box-shadow:0 10px 0 var(--soft),0 18px 26px var(--shadow)}
b{display:flex;min-height:62px;align-items:center;justify-content:center;font-size:21px;line-height:1.3}small{display:block;margin-top:8px;font-size:17px;color:var(--muted)}
"@ "<h2>$(Format-Html $t.flowTitle)</h2><div class='row'>$steps</div>"

        # Showcase: one panel for Review, one for Timeline.
        $panels = ''
        $n = 0
        foreach ($p in @{ s = 'review'; w = $t.showA }, @{ s = 'timeline'; w = $t.showB }) {
            $tilt = if (($n % 2) -eq 0) { -13 * $flip } else { 13 * $flip }
            $order = if (($n % 2) -eq 0) { 'row' } else { 'row-reverse' }
            $panels += "<div class='panel' style='flex-direction:$order'><div class='words'><h3>$(Format-Html $p.w[0])</h3><p>$(Format-Html $p.w[1])</p></div><div class='shot' style='transform:perspective(1200px) rotateY(${tilt}deg)'><img src='$(& $screen $p.s)'></div></div>"
            $n++
        }
        Save-Art "showcase-$id" 1000 790 $theme $t @"
.panel{height:378px;margin-bottom:16px;border-radius:26px;display:flex;align-items:center;gap:28px;padding:0 34px;border:1.5px solid var(--line);background:radial-gradient(520px 300px at 70% 50%,var(--glow),transparent 70%),var(--card2)}
.words{width:330px;flex:none}h3{font-size:31px;line-height:1.3;margin-bottom:14px}p{font-size:20px;line-height:1.55;color:var(--muted)}
.shot{flex:1;border-radius:14px;overflow:hidden;border:1.5px solid var(--line);box-shadow:0 28px 46px var(--shadow);direction:ltr;height:322px}
.shot img{display:block;width:100%}
"@ $panels

        # Footer.
        Save-Art "footer-$id" 1000 190 $theme $t @"
.f{position:absolute;inset:4px 4px 16px;border-radius:26px;display:flex;align-items:center;gap:24px;padding:0 34px;border:1.5px solid var(--line);box-shadow:0 8px 0 var(--soft);
background:radial-gradient(420px 200px at 50% 120%,var(--glow),transparent 70%),var(--card2)}
img{width:92px;height:92px;border-radius:22px;box-shadow:0 12px 24px var(--shadow)}
p{flex:1;font-size:25px;font-weight:700;line-height:1.4}
span{font-size:19px;font-weight:700;padding:15px 24px;border-radius:15px;background:var(--accent);color:var(--on);box-shadow:0 6px 0 var(--soft);white-space:nowrap}
"@ "<div class='f'><img src='$mark'><p>$(Format-Html $t.footer)</p><span>$(Format-Html $t.footerButton)</span></div>"

        # The moving banner: the picture above, plus orbit light drawn in SVG. It holds no text and stops for reduced motion.
        $bitmap = [Drawing.Bitmap]::new((Join-Path $out "hero-$id.png"))
        $flat = [Drawing.Bitmap]::new($bitmap.Width, $bitmap.Height)
        $g = [Drawing.Graphics]::FromImage($flat)
        $g.Clear([Drawing.ColorTranslator]::FromHtml($(if ($theme -eq 'dark') { '#0d1117' } else { '#ffffff' })))
        $g.DrawImage($bitmap, 0, 0, $bitmap.Width, $bitmap.Height)
        $g.Dispose(); $bitmap.Dispose()
        $jpeg = [IO.MemoryStream]::new()
        $codec = [Drawing.Imaging.ImageCodecInfo]::GetImageEncoders() | Where-Object MimeType -eq 'image/jpeg'
        $quality = [Drawing.Imaging.EncoderParameters]::new(1)
        $quality.Param[0] = [Drawing.Imaging.EncoderParameter]::new([Drawing.Imaging.Encoder]::Quality, [long]90)
        $flat.Save($jpeg, $codec, $quality); $flat.Dispose()
        $cx = if ($lang -eq 'fa') { 183 } else { 817 }
        $accent = if ($theme -eq 'dark') { '#5fd0f0' } else { '#00607a' }
        $alt = Format-Html "Revifox. $($t.title) $($t.sub)"
        $svg = @"
<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="420" viewBox="0 0 1000 420" role="img" aria-label="$alt">
<style>.o{transform-origin:${cx}px 187px;animation:spin 14s linear infinite}.p{animation:pulse 3.6s ease-in-out infinite}
@keyframes spin{to{transform:rotate(360deg)}}@keyframes pulse{50%{opacity:.15}}
@media (prefers-reduced-motion:reduce){.o,.p{animation:none}}</style>
<image width="1000" height="420" href="data:image/jpeg;base64,$([Convert]::ToBase64String($jpeg.ToArray()))"/>
<g class="o" fill="none" stroke="$accent">
<circle cx="$cx" cy="187" r="170" stroke-opacity=".35" stroke-dasharray="3 14"/>
<circle cx="$($cx + 170)" cy="187" r="6" fill="$accent" stroke="none"/>
<circle cx="$($cx - 170)" cy="187" r="3.5" fill="$accent" stroke="none"/>
</g>
<circle class="p" cx="$cx" cy="187" r="182" fill="none" stroke="$accent" stroke-opacity=".3"/>
</svg>
"@
        [IO.File]::WriteAllText((Join-Path $out "hero-$id.svg"), $svg, [Text.UTF8Encoding]::new($false))
        Remove-Item -LiteralPath (Join-Path $out "hero-$id.png")
        "drawn $id"
    }
}
Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue

$files = Get-ChildItem $out, $shotsOut -File
"pictures=$($files.Count) total=$([Math]::Round(($files | Measure-Object Length -Sum).Sum / 1MB, 1)) MB"
