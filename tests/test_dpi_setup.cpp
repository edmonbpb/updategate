// Scratch DPI hit-test harness for the integrated installer wizard. Not part of
// the repository: it includes the product source and drives the real layout() and
// hit_test() at four display scales through the pages that own those controls.
#include <cstdio>
#include "ug_setup_unit.h"

static int g_checks = 0;

static int run_scale(float scale) {
    g_scale = scale;
    const float w = 640.0f;
    const float h = 448.0f;
    geometry geo = layout(w, h);
    int failures = 0;

    auto probe = [&](const char* name, const RectF& r, int want) {
        float px = (r.X + r.Width / 2) * scale;
        float py = (r.Y + r.Height / 2) * scale;
        int got = hit_test(w, h, px / scale, py / scale);
        std::printf("scale=%.2f %-11s physical=(%.1f,%.1f) -> %d expected %d %s\n", scale, name, px, py, got, want,
                    got == want ? "OK" : "FAIL");
        g_checks++;
        if (got != want) failures++;
        px = r.X * scale + 1.0f;
        py = r.Y * scale + 1.0f;
        got = hit_test(w, h, px / scale, py / scale);
        g_checks++;
        if (got != want) {
            std::printf("scale=%.2f %-11s top-left+1px -> %d FAIL\n", scale, name, got);
            failures++;
        }
    };

    g_page = PAGE_WELCOME;
    probe("primary", geo.next, primary_id(PAGE_WELCOME, installed()));
    probe("cancel", geo.cancel, ID_CANCEL);

    g_page = PAGE_OPTIONS;
    probe("primary", geo.next, primary_id(PAGE_OPTIONS, installed()));
    for (int i = 0; i < 4; i++) {
        char label[16];
        std::snprintf(label, sizeof(label), "option%d", i);
        probe(label, row_rect(geo, i), ID_CHK_SHORTCUT + i);
    }

    g_page = PAGE_PATH;
    probe("browse", geo.browse, ID_BROWSE);

    return failures;
}

int main() {
    int failures = 0;
    for (float s : {1.0f, 1.25f, 1.5f, 2.0f}) failures += run_scale(s);
    std::printf("setup hit-test checks: %d, failures: %d\n", g_checks, failures);
    return failures ? 1 : 0;
}
