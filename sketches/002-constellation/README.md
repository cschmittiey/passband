# Constellation — user-authored paths

## Design stance

A saved route through existing rooms, calls, posts, and private notes can match how an investigation actually unfolds better than another channel hierarchy.

## Key choices

- Layout: numbered path stops, current-room Stream, attached evidence collection, ambient rhythm.
- Typography: Space Grotesk for warm technical product language; mono only for exact data.
- Color: dark instrument field with lime action, cyan replies, amber rhythm change, violet private boundaries.
- Interaction: review the whole collection and its sources; private path by default; private stops omitted when shared.

## Trade-offs

- Strong at: investigations, projects, guided discovery, stable cross-room context, mobile stop-by-stop navigation.
- Weak at: introduces a new object/vocabulary; requires deletion/access and sharing rules; not a replacement for a plain room directory.
- Not solved: whether a Path is local-only or a shareable signed object. Start local; sharing needs a separate design/RFC.

## Best for

Later Community Home, discovery, incident response, and curated community guides.

## Run

Open `index.html` directly or serve `sketches/` over HTTP. Controls are demonstration-only; all content is static fixture data.
