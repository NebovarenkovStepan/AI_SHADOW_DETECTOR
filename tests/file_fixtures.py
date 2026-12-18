"""Generated synthetic documents only; no committed documents or user content."""
import io
from xml.sax.saxutils import escape
import zipfile


def docx_bytes(text="Текст документа", xml=None):
    if xml is None:
        xml = ('<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
               '<w:body><w:p><w:r><w:t>'+escape(text)+'</w:t></w:r></w:p>'
               '<w:p><w:r><w:t>Second paragraph</w:t></w:r></w:p></w:body></w:document>')
    stream = io.BytesIO()
    with zipfile.ZipFile(stream, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("[Content_Types].xml", '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"/>')
        archive.writestr("word/document.xml", xml)
    return stream.getvalue()


def pdf_bytes(texts=("Synthetic PDF content",), encrypted=False):
    from pypdf import PdfWriter
    from pypdf.generic import DictionaryObject, NameObject, DecodedStreamObject
    writer = PdfWriter()
    for text in texts:
        page = writer.add_blank_page(width=300, height=200)
        font = DictionaryObject({NameObject("/Type"):NameObject("/Font"),
                                 NameObject("/Subtype"):NameObject("/Type1"),
                                 NameObject("/BaseFont"):NameObject("/Helvetica")})
        page[NameObject("/Resources")] = DictionaryObject(
            {NameObject("/Font"):DictionaryObject({NameObject("/F1"):font})})
        if text:
            encoded = text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
            stream = DecodedStreamObject()
            stream.set_data(f"BT /F1 12 Tf 10 100 Td ({encoded}) Tj ET".encode("ascii"))
            page[NameObject("/Contents")] = writer._add_object(stream)
    if encrypted:
        writer.encrypt("synthetic-test-password")
    output = io.BytesIO()
    writer.write(output)
    return output.getvalue()


def sample_files():
    return [
        ("Привет.txt", "text/plain", "Первая строка\nВторая строка\n".encode(), "Первая строка"),
        ("sample.csv", "text/csv", b"name,value\nsynthetic,example\n", "synthetic,example"),
        ("sample.json", "application/json", b'{"message":"Synthetic JSON"}', "Synthetic JSON"),
        ("sample.pdf", "application/pdf", pdf_bytes(), "Synthetic PDF content"),
        ("sample.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
         docx_bytes(), "Текст документа"),
    ]


def multipart_files(files, prompt=None):
    chunks = []
    if prompt is not None:
        chunks.append(b'--lab\r\nContent-Disposition: form-data; name="prompt"\r\n\r\n'+prompt.encode()+b"\r\n")
    for index, entry in enumerate(files):
        name, mime, data = entry[:3]
        header = f'--lab\r\nContent-Disposition: form-data; name="upload{index}"; filename="{name}"\r\nContent-Type: {mime}\r\n\r\n'
        chunks.append(header.encode()+data+b"\r\n")
    return b"".join(chunks)+b"--lab--\r\n"
