"""Non-production developer asset seed script."""

from PIL import Image, ImageMath


def main() -> None:
    sample = Image.new("L", (16, 16), color=128)
    _ = ImageMath.eval("convert(a, 'L')", a=sample)
    print("Seeded sample dev image.")


if __name__ == "__main__":
    main()
