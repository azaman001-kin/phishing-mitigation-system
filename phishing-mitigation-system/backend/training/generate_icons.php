<?php
declare(strict_types=1);

$iconDir = __DIR__ . '/../../extension/icons';
if (!is_dir($iconDir)) {
    mkdir($iconDir, 0777, true);
}

/**
 * Generates an ultra-crisp, premium cybersecurity emblem:
 * A sleek navy shield with a solid silver/white lock and keyhole.
 * Uses 8x supersampling with filled primitive boolean subtraction
 * for flawless, artifact-free, vector-grade curves.
 */
function generateCleanIcon(int $targetSize, string $outputPath): void
{
    $scale = 8;
    $canvasSize = $targetSize * $scale;

    $canvas = imagecreatetruecolor($canvasSize, $canvasSize);
    imagesavealpha($canvas, true);
    imagealphablending($canvas, true);

    $transparent = imagecolorallocatealpha($canvas, 0, 0, 0, 127);
    imagefill($canvas, 0, 0, $transparent);

    // Palette: Modern cybersecurity deep slate & cobalt
    $shadowColor  = imagecolorallocatealpha($canvas, 10, 15, 30, 80);
    $rimColor     = imagecolorallocate($canvas, 37, 99, 235);   // Crisp Cobalt #2563eb
    $shieldDark   = imagecolorallocate($canvas, 15, 23, 42);   // Midnight Slate #0f172a
    $shieldPlate  = imagecolorallocate($canvas, 24, 34, 53);   // Dark Slate #182235
    $lockBodyCol  = imagecolorallocate($canvas, 255, 255, 255); // Pure White
    $lockShackle  = imagecolorallocate($canvas, 241, 245, 249); // Clean Snow #f1f5f9
    $keyholeCol   = imagecolorallocate($canvas, 15, 23, 42);   // Dark Slate cutout

    $cx = (float)($canvasSize / 2);
    $cy = (float)($canvasSize / 2);
    $w = (float)$canvasSize;
    $h = (float)$canvasSize;

    $drawPoly = function ($pts, $color) use ($canvas) {
        $intPts = array_map(fn($v) => (int)round($v), $pts);
        imagefilledpolygon($canvas, $intPts, $color);
    };

    $getShieldPoints = function (float $inset) use ($w, $h): array {
        $top = $h * 0.06 + $inset;
        $bot = $h * 0.94 - $inset * 0.7;
        $left = $w * 0.10 + $inset;
        $right = $w * 0.90 - $inset;
        $midY = $h * 0.58;
        $midHighY = $h * 0.22 + $inset * 0.3;
        $cx = $w * 0.5;

        return [
            $cx, $top,
            $right * 0.78 + $cx * 0.22, $top + ($midHighY - $top) * 0.45,
            $right, $midHighY,
            $right - ($w * 0.025), $midY,
            $right - ($w * 0.08), $midY + ($bot - $midY) * 0.45,
            $cx + ($w * 0.12), $bot - ($h * 0.07),
            $cx, $bot,
            $cx - ($w * 0.12), $bot - ($h * 0.07),
            $left + ($w * 0.08), $midY + ($bot - $midY) * 0.45,
            $left + ($w * 0.025), $midY,
            $left, $midHighY,
            $left * 0.78 + $cx * 0.22, $top + ($midHighY - $top) * 0.45,
        ];
    };

    if ($targetSize <= 16) {
        // High-contrast, bold geometry for 16px toolbar icon
        $drawPoly($getShieldPoints(0.0), $rimColor);
        $drawPoly($getShieldPoints($scale * 1.5), $shieldDark);

        // Bold, legible lock silhouette
        $shackleW = (int)($w * 0.38);
        $shackleH = (int)($h * 0.40);
        $shackleInnerW = (int)($w * 0.18);
        $shackleInnerH = (int)($h * 0.20);
        $shCenterY = (int)($h * 0.36);

        imagefilledellipse($canvas, (int)$cx, $shCenterY, $shackleW, $shackleH, $lockBodyCol);
        imagefilledellipse($canvas, (int)$cx, $shCenterY, $shackleInnerW, $shackleInnerH, $shieldDark);

        // Lock body
        $bw = (int)($w * 0.46);
        $bh = (int)($h * 0.34);
        $bx = (int)($cx - ($bw / 2));
        $by = (int)($h * 0.44);
        imagefilledrectangle($canvas, $bx, $by, $bx + $bw, $by + $bh, $lockBodyCol);
        // Small keyhole dot
        imagefilledellipse($canvas, (int)$cx, (int)($by + $bh * 0.45), (int)($w * 0.10), (int)($w * 0.10), $shieldDark);
    } else {
        // Full rich rendering for 48px and 128px
        // 1. Soft shadow
        $shadowPts = $getShieldPoints($scale * 0.8);
        for ($i = 1; $i < count($shadowPts); $i += 2) {
            $shadowPts[$i] += ($scale * 2.2);
        }
        $drawPoly($shadowPts, $shadowColor);

        // 2. Shield Rim (Modern Cobalt)
        $drawPoly($getShieldPoints(0.0), $rimColor);

        // 3. Shield Outer Fill
        $drawPoly($getShieldPoints($scale * 3.5), $shieldDark);

        // 4. Inset Plate
        $drawPoly($getShieldPoints($scale * 7.0), $shieldPlate);

        // 5. Lock Geometry
        $lockBodyW = (int)($w * 0.38);
        $lockBodyH = (int)($h * 0.28);
        $lockBodyX = (int)($cx - ($lockBodyW / 2));
        $lockBodyY = (int)($cy + ($h * 0.02));

        $outerShackleW = (int)($w * 0.28);
        $outerShackleH = (int)($h * 0.30);
        $innerShackleW = (int)($w * 0.15);
        $innerShackleH = (int)($h * 0.18);
        $shackleCenterY = (int)($lockBodyY - ($outerShackleH * 0.18));

        imagefilledellipse($canvas, (int)$cx, $shackleCenterY, $outerShackleW, $outerShackleH, $lockShackle);

        $legThickness = (int)(($outerShackleW - $innerShackleW) / 2);
        imagefilledrectangle(
            $canvas,
            (int)($cx - ($outerShackleW / 2)),
            $shackleCenterY,
            (int)($cx - ($outerShackleW / 2) + $legThickness),
            $lockBodyY + (int)($scale * 2),
            $lockShackle
        );
        imagefilledrectangle(
            $canvas,
            (int)($cx + ($outerShackleW / 2) - $legThickness),
            $shackleCenterY,
            (int)($cx + ($outerShackleW / 2)),
            $lockBodyY + (int)($scale * 2),
            $lockShackle
        );

        imagefilledellipse($canvas, (int)$cx, $shackleCenterY, $innerShackleW, $innerShackleH, $shieldPlate);
        imagefilledrectangle(
            $canvas,
            (int)($cx - ($innerShackleW / 2)),
            $shackleCenterY,
            (int)($cx + ($innerShackleW / 2)),
            $lockBodyY + (int)($scale * 2),
            $shieldPlate
        );

        $cornerRadius = (int)($scale * 4);
        imagefilledrectangle(
            $canvas,
            $lockBodyX + $cornerRadius,
            $lockBodyY,
            $lockBodyX + $lockBodyW - $cornerRadius,
            $lockBodyY + $lockBodyH,
            $lockBodyCol
        );
        imagefilledrectangle(
            $canvas,
            $lockBodyX,
            $lockBodyY + $cornerRadius,
            $lockBodyX + $lockBodyW,
            $lockBodyY + $lockBodyH - $cornerRadius,
            $lockBodyCol
        );
        imagefilledellipse($canvas, $lockBodyX + $cornerRadius, $lockBodyY + $cornerRadius, $cornerRadius * 2, $cornerRadius * 2, $lockBodyCol);
        imagefilledellipse($canvas, $lockBodyX + $lockBodyW - $cornerRadius, $lockBodyY + $cornerRadius, $cornerRadius * 2, $cornerRadius * 2, $lockBodyCol);
        imagefilledellipse($canvas, $lockBodyX + $cornerRadius, $lockBodyY + $lockBodyH - $cornerRadius, $cornerRadius * 2, $cornerRadius * 2, $lockBodyCol);
        imagefilledellipse($canvas, $lockBodyX + $lockBodyW - $cornerRadius, $lockBodyY + $lockBodyH - $cornerRadius, $cornerRadius * 2, $cornerRadius * 2, $lockBodyCol);

        $khTopY = (int)($lockBodyY + ($lockBodyH * 0.35));
        $khRadius = (int)($w * 0.038);
        imagefilledellipse($canvas, (int)$cx, $khTopY, $khRadius * 2, $khRadius * 2, $keyholeCol);

        $khStemW = (int)($w * 0.032);
        $khStemH = (int)($lockBodyH * 0.34);
        imagefilledrectangle(
            $canvas,
            (int)($cx - ($khStemW / 2)),
            $khTopY + (int)($khRadius * 0.4),
            (int)($cx + ($khStemW / 2)),
            $khTopY + (int)($khRadius * 0.4) + $khStemH,
            $keyholeCol
        );
    }

    $targetImg = imagecreatetruecolor($targetSize, $targetSize);
    imagesavealpha($targetImg, true);
    imagealphablending($targetImg, false);
    $targetTrans = imagecolorallocatealpha($targetImg, 0, 0, 0, 127);
    imagefill($targetImg, 0, 0, $targetTrans);

    imagecopyresampled(
        $targetImg,
        $canvas,
        0, 0, 0, 0,
        $targetSize, $targetSize,
        $canvasSize, $canvasSize
    );

    imagepng($targetImg, $outputPath, 9);
    imagedestroy($targetImg);
    imagedestroy($canvas);

    echo "Generated clean icon: {$outputPath} ({$targetSize}x{$targetSize})\n";
}

generateCleanIcon(16, "{$iconDir}/icon16.png");
generateCleanIcon(48, "{$iconDir}/icon48.png");
generateCleanIcon(128, "{$iconDir}/icon128.png");
