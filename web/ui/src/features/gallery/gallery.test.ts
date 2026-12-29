import { describe, expect, it } from "vitest";
import { MAX_IMAGES, galleryFromRender } from "./gallery";

const png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
const jpeg = "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAP8=";

describe("galleryFromRender", () => {
  it("tiene PNG e JPEG con la firma giusta e le righe con errore", () => {
    const g = galleryFromRender({
      rows: [
        { url: "https://a.example.com/", status: 200 },
        { url: "https://b.example.com/", error: "ERR_TUNNEL_CONNECTION_FAILED" },
      ],
      images: [
        { url: "https://a.example.com/", title: "Login", status: 200, content_type: "image/png", base64: png },
        { url: "https://c.example.com/", content_type: "image/jpeg", base64: jpeg, status: 401 },
      ],
    });
    expect(g?.images.map((i) => i.url)).toEqual(["https://a.example.com/", "https://c.example.com/"]);
    expect(g?.images[0].src.startsWith("data:image/png;base64,iVBOR")).toBe(true);
    expect(g?.images[1].status).toBe(401);
    expect(g?.failures).toEqual([{ url: "https://b.example.com/", error: "ERR_TUNNEL_CONNECTION_FAILED" }]);
    expect(g?.dropped).toBe(0);
  });

  it("scarta SVG, firme sbagliate e base64 non valido", () => {
    const g = galleryFromRender({
      images: [
        { url: "https://x.example.com/", content_type: "image/svg+xml", base64: "PHN2Zz4=" },
        { url: "https://x.example.com/", content_type: "image/png", base64: jpeg },
        { url: "https://x.example.com/", content_type: "image/png", base64: png + "\"><script>" },
        { url: "https://ok.example.com/", content_type: "image/png", base64: png },
      ],
    });
    expect(g?.images.length).toBe(1);
    expect(g?.dropped).toBe(3);
  });

  it("si ferma al tetto di immagini", () => {
    const images = Array.from({ length: MAX_IMAGES + 5 }, (_, i) => ({ url: `https://h${i}.example.com/`, content_type: "image/png", base64: png }));
    const g = galleryFromRender({ images });
    expect(g?.images.length).toBe(MAX_IMAGES);
    expect(g?.dropped).toBe(5);
  });

  it("niente da mostrare: null", () => {
    expect(galleryFromRender(null)).toBeNull();
    expect(galleryFromRender({ rows: [{ url: "https://a.example.com/" }] })).toBeNull();
    expect(galleryFromRender("x")).toBeNull();
  });
});
