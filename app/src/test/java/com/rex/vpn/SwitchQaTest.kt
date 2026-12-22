package com.rex.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

/** Pure layout maths behind the Switch sheet: height cap, list room, width cap, selected-card scroll. */
class SwitchQaTest {

    @Test fun sheetHeightCappedAtEightyPercent() {
        assertEquals(1600, switchSheetMaxHeight(2000))
        assertEquals(800, switchSheetMaxHeight(1000))
        assertEquals(0, switchSheetMaxHeight(0))
        assertEquals(0, switchSheetMaxHeight(-500))
    }

    @Test fun listGetsSheetHeightMinusChrome() {
        // 2000px screen -> 1600px sheet; 300px of handle/title/chips leaves 1300px of list.
        assertEquals(1300, switchListMaxHeight(2000, chromePx = 300, minPx = 140))
        // Chrome taller than the sheet (tiny/landscape screen, huge fonts): keep a usable minimum list.
        assertEquals(140, switchListMaxHeight(400, chromePx = 300, minPx = 140))
        assertEquals(140, switchListMaxHeight(0, chromePx = 0, minPx = 140))
    }

    @Test fun sheetWidthFullOnPhoneCappedOnWideScreens() {
        assertEquals(1080, switchSheetMaxWidth(1080, capPx = 1680))   // phone: full width
        assertEquals(1680, switchSheetMaxWidth(2560, capPx = 1680))   // tablet/landscape: capped
        assertEquals(0, switchSheetMaxWidth(0, capPx = 1680))
    }

    @Test fun selectedCardScrollOnlyWhenBelowTheFold() {
        // Fully visible: no scroll (first items stay put, nothing slides under the chips).
        assertEquals(0, switchScrollTarget(cardTopPx = 8, cardBottomPx = 200, viewportHeightPx = 900, topGapPx = 8))
        assertEquals(0, switchScrollTarget(cardTopPx = 700, cardBottomPx = 900, viewportHeightPx = 900, topGapPx = 8))
        // Below the fold / half-clipped at the bottom edge: align its top, fully in view.
        assertEquals(992, switchScrollTarget(cardTopPx = 1000, cardBottomPx = 1200, viewportHeightPx = 900, topGapPx = 8))
        assertEquals(842, switchScrollTarget(cardTopPx = 850, cardBottomPx = 1050, viewportHeightPx = 900, topGapPx = 8))
        // Degenerate viewport (not laid out yet): never scroll.
        assertEquals(0, switchScrollTarget(cardTopPx = 1000, cardBottomPx = 1200, viewportHeightPx = 0, topGapPx = 8))
    }
}
