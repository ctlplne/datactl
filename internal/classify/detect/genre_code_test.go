package detect

import "testing"

func TestSourceCodeDocuments(t *testing.T) {
	pos := []genreCase{
		{"go", "package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfor i := 0; i < 3; i++ {\n\t\tfmt.Println(i)\n\t}\n}\n"},
		{"python", "import os\nimport sys\n\ndef load(path):\n    with open(path) as f:\n        return f.read()\n\nif __name__ == \"__main__\":\n    print(load(sys.argv[1]))\n"},
		{"js", "const express = require('express');\nconst app = express();\n\napp.get('/health', (req, res) => {\n  res.send('ok');\n});\n\napp.listen(3000, () => console.log('up'));\n"},
		{"java", "public class Counter {\n    private int total;\n\n    public void add(int n) {\n        if (n > 0) {\n            total += n;\n        }\n    }\n\n    public int get() {\n        return total;\n    }\n}\n"},
		{"c", "#include <stdio.h>\n\nint main(void) {\n    int i;\n    for (i = 0; i < 3; i++) {\n        printf(\"%d\\n\", i);\n    }\n    return 0;\n}\n"},
		{"rust", "use std::collections::HashMap;\n\nfn count(words: &[&str]) -> HashMap<String, usize> {\n    let mut m = HashMap::new();\n    for w in words {\n        *m.entry(w.to_string()).or_insert(0) += 1;\n    }\n    m\n}\n"},
		{"php", "<?php\nfunction total($items) {\n    $sum = 0;\n    foreach ($items as $item) {\n        $sum += $item['price'];\n    }\n    return $sum;\n}\n"},
		{"ruby", "class Order\n  def initialize(items)\n    @items = items\n  end\n\n  def total\n    @items.sum { |i| i.price }\n  end\nend\n"},
		{"shell", "#!/bin/bash\nset -e\nfor f in *.log; do\n  if [ -s \"$f\" ]; then\n    gzip \"$f\"\n  fi\ndone\necho done\n"},
		{"csharp", "using System;\n\nnamespace Demo {\n    public class Program {\n        public static void Main(string[] args) {\n            Console.WriteLine(\"hi\");\n        }\n    }\n}\n"},
		{"ts", "export interface User {\n  id: number;\n  name: string;\n}\n\nexport function label(u: User): string {\n  return `${u.id}:${u.name}`;\n}\n"},
		{"kotlin", "fun main() {\n    val xs = listOf(1, 2, 3)\n    for (x in xs) {\n        println(x * 2)\n    }\n}\n"},
		{"swift", "import Foundation\n\nfunc greet(name: String) -> String {\n    return \"Hello, \\(name)\"\n}\n\nlet message = greet(name: \"Sam\")\nprint(message)\n"},
		{"sql", "CREATE TABLE users (\n  id INT PRIMARY KEY,\n  name TEXT\n);\nINSERT INTO users (id, name) VALUES (1, 'a');\nSELECT * FROM users WHERE id = 1;\n"},
		{"cpp", "#include <vector>\n#include <iostream>\n\nint main() {\n    std::vector<int> v = {1, 2, 3};\n    for (auto x : v) {\n        std::cout << x << std::endl;\n    }\n    return 0;\n}\n"},
	}
	neg := []genreCase{
		{"prose", "If you want to know what happened, return to the place where we met, and then for a while just wait."},
		{"recipe", "Mix the flour and the butter. If the dough is sticky, add a little flour; for a crisper crust, bake it longer. Return to the oven after ten minutes and turn the tray."},
		{"legal", "The Supplier shall indemnify the Customer (as defined in clause 4) against any claim (whether in contract or tort), save as provided in clause 9(b); where permitted by law, liability shall be limited."},
		{"email", "Hi Sam, thanks for the update. I think we should return to this on Monday; if the numbers change, call me (or Lee) and we can adjust. Best, Dana."},
		{"poem", "The road not taken, the door left ajar,\nwe walk through the evening, not knowing how far;\nthe stars come out slowly, one after one,\nand all that we wanted is nearly done.\n"},
		{"csv", "id,name,city,amount\n1,Anna,Berlin,12.50\n2,Ben,Paris,9.00\n3,Cleo,Madrid,4.75\n4,Dev,Pune,7.25\n"},
		{"json", "{\"id\": 7, \"name\": \"Anna\", \"tags\": [\"a\", \"b\"], \"active\": true, \"address\": {\"city\": \"Berlin\"}}"},
		{"log", "2026-01-05 10:02:11 INFO request served in 12ms\n2026-01-05 10:02:12 WARN slow query 840ms\n2026-01-05 10:02:13 INFO request served in 9ms\n"},
		{"markdown", "# Release notes\n\nThis release improves startup time and fixes a crash when the file is empty. Thanks to everyone who reported it.\n\n- faster start\n- fewer crashes\n"},
		{"math", "Let x be a real number such that f(x) = 0. Then for every n there exists a value y with |y - x| < 1/n, and the sequence converges (see Theorem 3)."},
		{"yaml", "name: build\non: push\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n      - run: make test\n"},
		{"wiki", "In computer science, a function is a named block of code. Languages such as Python and Go use a keyword to define one; for example, def in Python and func in Go."},
		{"de", "Wenn du wissen willst, was passiert ist, kehre an den Ort zurück, an dem wir uns getroffen haben, und warte dann eine Weile."},
		{"ja", "何が起きたのか知りたければ、私たちが会った場所に戻って、しばらく待ってください。そのあと連絡します。"},
		{"zh", "如果你想知道发生了什么，请回到我们见面的地方，然后等一会儿。我稍后联系你，谢谢。"},
	}
	runGenre(t, "ip.source_code", pos, neg)
}
