# httpc mark primitive

the httpc mark is the conjugate letter of httpc, one closed contour.

## construction

the mark's own description gives its construction.

- the conjugate letter of httpc: one closed contour, an open c whose two inner returns face each other across the bore
- the drawing is carried into the 512 canon at ink 377 from its original 640 unit frame

## frame

- viewbox `0 0 512 512`, one `<path id="mark">` with `fill-rule="evenodd"`, fill `#000000` in `assets/mark.svg` and `#ffffff` in `assets/mark-dark.svg`
- ink box `268 x 377`, centred on `(256, 256)`
- 1 closed subpath in lowercase relative commands

## canon wrapper

- the drawing was carried from its `0 0 640 640` frame by a uniform scale of `0.73204` and a translation, so the longer side of its ink is 377 and its box centres on `(256, 256)`
- an overlay of the carried original and the new path agrees at iou `0.99993`, with no pixel differing by more than 32 levels

## checks

- resvg renders the mark at 512, 64 and 32 px on `#ffffff` and `#000000`
- evenodd and nonzero renders match pixel for pixel
- the dark file differs from the light file in its fill value alone
