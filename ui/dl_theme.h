#ifndef DISKLIGHT_THEME_H
#define DISKLIGHT_THEME_H

#include <windows.h>

/* Sharp, native Windows light surface palette (zero shadows, zero flash). */
#define DL_CLR_BG_WHITE        RGB(255, 255, 255) /* lists & inspector */
#define DL_CLR_BG_STRIP        RGB(242, 244, 247) /* persistent top/bottom strips */
#define DL_CLR_BG_SUBTLE       RGB(248, 250, 252) /* hover / alternating subtle */
#define DL_CLR_BG_SELECT       RGB(228, 244, 245) /* selected row highlight */
#define DL_CLR_BORDER          RGB(216, 222, 230) /* 1px crisp hairlines */
#define DL_CLR_TEXT            RGB(23,  32,  42)  /* primary charcoal */
#define DL_CLR_TEXT_MUTED      RGB(92,  103, 115) /* secondary slate */

/* Electric teal accent */
#define DL_CLR_ACCENT          RGB(0,   139, 148)
#define DL_CLR_ACCENT_DARK     RGB(0,   115, 123)
#define DL_CLR_ACCENT_SOFT     RGB(229, 245, 246)

/* Semantic status colors */
#define DL_CLR_SAFE_FG         RGB(31,  122, 76)
#define DL_CLR_SAFE_BG         RGB(230, 244, 236)
#define DL_CLR_WARN_FG         RGB(168, 92,  0)
#define DL_CLR_WARN_BG         RGB(255, 244, 224)
#define DL_CLR_AMBER_STRIPE_A  RGB(244, 180, 52)
#define DL_CLR_AMBER_STRIPE_B  RGB(217, 140, 12)
#define DL_CLR_INFO_FG         RGB(82,  96,  109)
#define DL_CLR_INFO_BG         RGB(232, 237, 242)
#define DL_CLR_DANGER_FG       RGB(178, 34,  34)
#define DL_CLR_USED_BAR        RGB(184, 198, 212)

static inline int dl_scale(int px, UINT dpi) {
    return MulDiv(px, (int)dpi, 96);
}

#endif /* DISKLIGHT_THEME_H */
