// Package invoice provides a conservative local image preparation utility.
package invoice

import (
 "context"
 "errors"
 "image"
 "image/draw"
 "image/color"
 _ "image/jpeg"
 "image/png"
 "io"
 "os"
 "os/exec"
 "bytes"
 "encoding/csv"
 "strconv"
 "strings"
 "time"
)

const maxInput = 20 << 20
const maxPixels = 16_000_000

// RedactText removes all OCR-detected words except explicitly selected words.
// The resulting PNG is a new image without original metadata. OCR can miss
// text; the output MUST be reviewed before sharing. This is not anonymization.
func RedactText(ctx context.Context, input io.Reader, output io.Writer, lang string, keep map[string]bool) error {
 data, err := io.ReadAll(io.LimitReader(input,maxInput+1))
 if err != nil { return err }; if len(data)>maxInput {return errors.New("image too large")}
 cfg, _, err := image.DecodeConfig(bytes.NewReader(data))
 if err != nil {return err}
 if cfg.Width<=0 || cfg.Height<=0 || int64(cfg.Width)>maxPixels/int64(cfg.Height) {return errors.New("image dimensions exceed limit")}
 src, _, err := image.Decode(bytes.NewReader(data)); if err != nil {return err}
 bounds := src.Bounds()
 // Default to a blank canvas: only explicitly allowed OCR word boxes are
 // copied. Missed text, QR codes, signatures and background never pass by default.
 dst := image.NewRGBA(image.Rect(0,0,bounds.Dx(),bounds.Dy()))
 draw.Draw(dst,dst.Bounds(),image.NewUniform(color.White),image.Point{},draw.Src)
 ctx,cancel:=context.WithTimeout(ctx,30*time.Second); defer cancel()
 cmd:=exec.CommandContext(ctx,"tesseract","stdin","stdout","-l",lang,"tsv")
 // OCR the decoded pixels, not untrusted original metadata.
 var clean bytes.Buffer
 if err:=png.Encode(&clean,src);err!=nil{return err}
 cmd.Stdin=&clean
 tmp,err:=os.CreateTemp("","lucidgate-ocr-*");if err!=nil{return err}
 defer os.Remove(tmp.Name());defer tmp.Close()
 cmd.Stdout=tmp
 if err:=cmd.Run();err!=nil{return errors.New("local OCR failed")}
 if _,err:=tmp.Seek(0,io.SeekStart);err!=nil{return err}
 r:=csv.NewReader(io.LimitReader(tmp,16<<20));r.Comma='\t';r.FieldsPerRecord=12;r.LazyQuotes=true
 header,err:=r.Read();if err!=nil{return err};if header[0]!="level" || header[11]!="text" {return errors.New("unexpected OCR format")}
 for {
  row,err:=r.Read();if err==io.EOF{break};if err!=nil{return err}
  if row[0]!="5" || !keep[strings.TrimSpace(row[11])] {continue}
  x,e1:=strconv.Atoi(row[6]);y,e2:=strconv.Atoi(row[7]);w,e3:=strconv.Atoi(row[8]);h,e4:=strconv.Atoi(row[9])
  if e1!=nil||e2!=nil||e3!=nil||e4!=nil||x<0||y<0||w<=0||h<=0||x>bounds.Dx()||y>bounds.Dy()||w>bounds.Dx()-x||h>bounds.Dy()-y{return errors.New("invalid OCR bounding box")}
  rect:=image.Rect(x,y,x+w,y+h)
  draw.Draw(dst,rect,src,bounds.Min.Add(rect.Min),draw.Src)
 }
 return png.Encode(output,dst)
}
