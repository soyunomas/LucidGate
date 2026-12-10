package main

import (
 "context"
 "flag"
 "fmt"
 "os"
 "strings"
 "lucidgate/privacy/invoice"
)

func run() error {
 lang:=flag.String("lang","spa+eng","Tesseract language models")
 words:=flag.String("keep","","Comma-separated exact OCR words to retain; default retains nothing")
 flag.Parse()
 if flag.NArg()!=2 {return fmt.Errorf("usage: invoice-redact [--lang spa+eng] [--keep words] input.jpg output.png")}
 in,err:=os.Open(flag.Arg(0));if err!=nil{return err};defer in.Close()
 keep:=map[string]bool{}
 for _,word:=range strings.Split(*words,","){if word=strings.TrimSpace(word);word!=""{keep[word]=true}}
 out,err:=os.OpenFile(flag.Arg(1),os.O_WRONLY|os.O_CREATE|os.O_EXCL,0600);if err!=nil{return err}
 err=invoice.RedactText(context.Background(),in,out,*lang,keep)
 closeErr:=out.Close()
 if err!=nil||closeErr!=nil{os.Remove(flag.Arg(1));if err!=nil{return err};return closeErr}
 fmt.Fprintln(os.Stderr,"Review the generated PNG before sharing. OCR is not a privacy guarantee.")
 return nil
}
func main(){if err:=run();err!=nil{fmt.Fprintln(os.Stderr,err);os.Exit(1)}}
