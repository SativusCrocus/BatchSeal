"""Render the README's original architecture SVG and animated GIF.

Install requirements/docs.txt in a separate environment. No browser, remote service,
payment data or runtime dependency is involved. Fonts are system fonts, not bundled.
"""
from pathlib import Path
import argparse
import html
import math
from PIL import Image, ImageDraw, ImageFont

WIDTH, HEIGHT = 1600, 1120
BG, PANEL, INK, MUTED, LINE = '#111315', '#1b1f21', '#f5f5f1', '#a7adb1', '#454d51'
LIME, GREEN, AMBER, RED = '#d5fc78', '#a4e1b0', '#f5c36b', '#fc8d9a'
ROOT = Path(__file__).resolve().parents[1]


def font_path(bold=False):
    names = (['/System/Library/Fonts/Supplemental/Arial Bold.ttf',
              '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf',
              'C:/Windows/Fonts/arialbd.ttf'] if bold else
             ['/System/Library/Fonts/Supplemental/Arial.ttf',
              '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf',
              'C:/Windows/Fonts/arial.ttf'])
    return next((p for p in names if Path(p).is_file()), None)


class Canvas:
    def __init__(self):
        self.image = Image.new('RGB', (WIDTH, HEIGHT), BG)
        self.draw = ImageDraw.Draw(self.image)
        self.svg = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{WIDTH}" height="{HEIGHT}" viewBox="0 0 {WIDTH} {HEIGHT}" role="img" aria-labelledby="title desc">',
                    '<title id="title">BatchSeal local verification architecture</title>',
                    '<desc id="desc">Independent checkpoints and dual-signed payee history authenticate local trust. Client-bound payment bytes are parsed, fingerprinted and checked by ten deterministic rules. Outputs are PASS, HOLD_FOR_APPROVAL or BLOCK_FAIL_CLOSED, with optional signed evidence. The public browser inspector has no vault access. Offline entitlements never change findings.</desc>']
        self.rect(0, 0, WIDTH, HEIGHT, BG, BG)

    def rect(self, x, y, w, h, fill=PANEL, stroke=LINE, width=2, radius=14):
        self.draw.rounded_rectangle((x, y, x+w, y+h), radius, fill=fill, outline=stroke, width=width)
        self.svg.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="{radius}" fill="{fill}" stroke="{stroke}" stroke-width="{width}"/>')

    def text(self, x, y, value, size=24, color=INK, bold=False):
        path = font_path(bold)
        font = ImageFont.truetype(path, size) if path else ImageFont.load_default(size=size)
        self.draw.text((x, y), value, font=font, fill=color, anchor='ls')
        self.svg.append(f'<text x="{x}" y="{y}" fill="{color}" font-family="Arial, DejaVu Sans, sans-serif" font-size="{size}" font-weight="{700 if bold else 400}">{html.escape(value)}</text>')

    def line(self, points, color=LINE, width=3, arrow=True):
        self.draw.line(points, fill=color, width=width, joint='curve')
        self.svg.append(f'<polyline points="{" ".join(f"{x},{y}" for x,y in points)}" fill="none" stroke="{color}" stroke-width="{width}" stroke-linejoin="round"/>')
        if arrow:
            x, y = points[-1]; px, py = points[-2]
            angle = math.atan2(y-py, x-px)
            triangle = [(x,y)] + [(x-13*math.cos(angle+s),y-13*math.sin(angle+s)) for s in (-.46,.46)]
            self.draw.polygon(triangle, fill=color)
            self.svg.append(f'<polygon points="{" ".join(f"{a},{b}" for a,b in triangle)}" fill="{color}"/>')

    def dot(self, points, fraction, color=LIME):
        lengths = [math.dist(a,b) for a,b in zip(points,points[1:])]
        distance = fraction * sum(lengths)
        for a,b,length in zip(points,points[1:],lengths):
            if distance <= length:
                ratio = distance / length
                x,y = (a[0]+(b[0]-a[0])*ratio, a[1]+(b[1]-a[1])*ratio)
                self.draw.ellipse((x-8,y-8,x+8,y+8),fill=color)
                return
            distance -= length


def scene(stage=-1, progress=0):
    c = Canvas()
    c.text(56, 65, 'BatchSeal / local verification architecture', 40, INK, True)
    captions = ['01  Select a client. Read the original payment bytes locally.',
                '02  Authenticate signed history against an independently protected checkpoint.',
                '03  Parse the file and derive client-keyed account fingerprints.',
                '04  Compare approved state: the substituted account does not match.',
                '05  R01_ACCOUNT_CHANGED returns BLOCK_FAIL_CLOSED.',
                '06  Optional signed evidence records the decision; no transfer is initiated.']
    c.text(56, 108, captions[stage] if stage >= 0 else 'Local data flow, independent trust and explicit product boundaries.', 25, LIME)
    for i in range(6):
        c.rect(56+i*248, 130, 228, 4, LIME if i==stage else LINE, BG, 0, 0)

    for x,w,title,lines in [
        (56,440,'INDEPENDENT CHECKPOINT',['Original identities + current head','Operator reviews and protects this copy']),
        (528,440,'MAKER + APPROVER',['Distinct Ed25519 signing identities','Review and countersign payee changes']),
        (1000,544,'RECOVERY + SURVIVING ROLE',['Rotate keys or restore encrypted backups','Review current trust after recovery'])]:
        c.rect(x,168,w,116,stroke=LIME if stage==1 and x<1000 else LINE)
        c.text(x+22,200,title,21,LIME,True)
        for i,line in enumerate(lines): c.text(x+22,236+i*28,line,22,MUTED)

    c.rect(40,322,1520,578,fill='#15191b',stroke='#66714b')
    c.text(64,356,'PRIVATE CLIENT WORKSPACE',21,LIME,True)
    c.text(1040,356,'Separate keys and HMAC per client',21,MUTED)

    checkpoint=[(276,284),(276,305),(585,305),(585,388)]
    signatures=[(748,284),(748,388)]
    c.line(checkpoint,LIME if stage==1 else LINE)
    c.line(signatures,LIME if stage==1 else LINE)

    c.rect(80,388,300,100,stroke=LIME if stage==0 else LINE)
    c.text(102,422,'Client-bound context',26,INK,True)
    c.text(102,454,'Session + expected head',22,MUTED)
    c.text(102,477,'Shared OS workspace; not tenancy',17,MUTED)
    c.rect(450,388,630,100,stroke=LIME if stage==1 else LINE)
    c.text(474,423,'Signed payee registry + trust checks',27,INK,True)
    c.text(474,457,'Signature chain / active keys / exact checkpoint',23,MUTED)
    c.text(1120,427,'Missing or stale trust?',23,RED,True)
    c.text(1120,461,'Fail closed before comparison.',22,MUTED)

    nodes = [(80,240,'Original file',['Original payment bytes','SHA-256 binding'],0),
             (390,280,'Parse + fingerprint',['10 parser profiles','HMAC-SHA256 accounts'],2),
             (760,320,'Deterministic engine',['10 rules / R01–R10','Approved vs supplied state'],3)]
    for x,w,title,lines,active in nodes:
        c.rect(x,548,w,144,fill='#272224' if stage==3 and active==3 else PANEL,
               stroke=RED if stage==3 and active==3 else LIME if stage==active else LINE,width=3)
        c.text(x+20,587,title,27 if w>240 else 25,INK,True)
        for i,line in enumerate(lines): c.text(x+20,627+i*31,line,21,MUTED)
    input_path=[(320,620),(390,620)]
    compare_path=[(670,620),(760,620)]
    trust_path=[(915,488),(915,548)]
    result_path=[(1080,620),(1150,620)]
    evidence_path=[(1305,727),(1305,790),(1080,790)]
    for points,active in [(input_path,2),(compare_path,3),(trust_path,3),(result_path,4),(evidence_path,5)]:
        color=RED if active==4 and stage==4 else LIME if stage==active else LINE
        c.line(points,color)
        if stage==active: c.dot(points,progress,color)
    if stage==1:
        c.dot(checkpoint,progress);c.dot(signatures,progress)

    c.rect(1150,522,350,205)
    c.text(1172,554,'ONE DECISION + FINDINGS',20,MUTED,True)
    for i,(label,color) in enumerate([('PASS',GREEN),('HOLD_FOR_APPROVAL',AMBER),('BLOCK_FAIL_CLOSED',RED)]):
        y=571+i*47
        if stage in (4,5) and i==2: c.rect(1165,y-3,320,41,'#3a262d',RED,2,6)
        c.text(1180,y+25,label,24,color,True)

    c.text(80,765,'No bank connection.',23,INK,True)
    c.text(80,799,'The operator enforces',21,MUTED)
    c.text(80,829,'the verification result.',21,MUTED)
    c.rect(390,748,690,116,stroke=LIME if stage==5 else LINE)
    c.text(414,785,'Optional Approver-signed evidence',28,INK,True)
    c.text(414,821,'File SHA-256 + registry head + decision + trust mode',23,MUTED)
    c.text(1120,850,'Evidence is not payment authorisation.',20,MUTED)

    for x,title,lines in [
        (56,'PUBLIC INSPECTOR / VERCEL',['Stateless syntax checks in the visitor’s browser.','No trusted payee registry or client-vault access.']),
        (816,'SIGNED OFFLINE ENTITLEMENTS',['Controls commercial feature access only.','Never changes findings or PASS / HOLD / BLOCK.'])]:
        c.rect(x,940,728,122)
        c.text(x+22,975,title,23,LIME,True)
        for i,line in enumerate(lines): c.text(x+22,1011+i*29,line,23,MUTED)
    c.text(56,1099,'Synthetic account-swap trace • no remote payment-file upload • no custody of funds • independent review still required',22,MUTED)
    return c


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out-dir',type=Path,default=ROOT/'web_inspector/assets')
    args=parser.parse_args();args.out_dir.mkdir(parents=True,exist_ok=True)
    static=scene()
    (args.out_dir/'architecture.svg').write_text('\n'.join(static.svg+['</svg>'])+'\n')
    frames=[]
    for stage in range(6):
        for frame in range(10):
            frames.append(scene(stage,frame/9).image.convert('P',palette=Image.Palette.ADAPTIVE,colors=128))
    durations=[160]*len(frames);durations[-1]=2400
    frames[0].save(args.out_dir/'architecture.gif',save_all=True,append_images=frames[1:],
                   duration=durations,loop=0,optimize=True,disposal=1)
    print('Rendered architecture.svg and architecture.gif; six-stage synthetic trace.')


if __name__=='__main__':
    main()
