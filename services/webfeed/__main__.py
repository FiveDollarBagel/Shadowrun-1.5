import os
import sys
import install
import publish

if __name__=='__main__':
    op=sys.argv[1:]
    if op==['receive']:
        publish.receive()
    elif os.geteuid()!=0:
        raise SystemExit('Administrative install and checks run on the designated host.')
    elif op==['web']:
        install.web()
    elif op==['ranked']:
        install.ranked()
    elif op==['check']:
        install.check()
    elif op==['watch']:
        install.watch()
    else:
        raise SystemExit('Expected web, ranked, receive, check or watch.')
