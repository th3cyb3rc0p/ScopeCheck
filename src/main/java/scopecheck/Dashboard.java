package scopecheck;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.ui.UserInterface;
import burp.api.montoya.ui.editor.EditorOptions;
import burp.api.montoya.ui.editor.RawEditor;
import java.awt.*;
import java.awt.event.*;
import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.List;
import java.util.*;
import java.util.function.Function;
import javax.swing.*;
import javax.swing.event.*;
import javax.swing.table.AbstractTableModel;
import static scopecheck.Model.*;
import static scopecheck.Ledger.*;

final class Dashboard extends JPanel {
    interface Actions {
        void loadMap();
        void watch(boolean on);
        default void reviewJwt(boolean on) {}
        void clear();
        void send(Row row);
    }
    private final Actions actions;
    private final Ledger ledger = new Ledger();
    private Snapshot snapshot = ledger.snapshot(0);
    final JTabbedPane tabs = new JTabbedPane();
    final JButton load = new JButton("Import site map");
    final JButton active = new JButton("Run active HEAD…");
    final JButton dismiss = new JButton("Dismiss");
    final JButton export = new JButton("Export HTML…");
    final JCheckBox watch = new JCheckBox("Watch in-scope traffic",true);
    final JLabel stats = new JLabel();
    final JLabel status = new JLabel("Set Burp target scope, then browse or import the site map.");
    final JLabel links = new JLabel();
    final JComboBox<String> kind = new JComboBox<>(new String[]{"Observed","Needs review","Context","All open","Dismissed"});
    final JComboBox<String> source = new JComboBox<>(new String[]{"All sources","Capture","Active HEAD","Matched GET + HEAD"});
    final JComboBox<String> outcome = new JComboBox<>(CHOICES.toArray(String[]::new));
    final JTextField filter = new JTextField(15);
    final Grid<Row> pages;
    final Grid<Finding> notes;
    final Grid<Run> runs;
    final Grid<Case> cases;
    final Grid<Signals.Item> evidence;
    final JComboBox<String> group = new JComboBox<>(new String[]{"All details",Signals.JS,Signals.JWT,Signals.PARAMS,Signals.HTTP,Signals.ACCESS});
    final JCheckBox jwt = new JCheckBox("Review JWT metadata",false);
    final JButton locate = new JButton("Show capture");
    final JLabel evidenceCount = new JLabel();
    private List<Signals.Item> details=List.of();
    private boolean settingOutcome;
    private boolean checking;

    Dashboard(Actions actions, UserInterface burp) {
        super(new BorderLayout(8,8));
        this.actions = actions;
        setBorder(BorderFactory.createEmptyBorder(10,12,10,12));
        JButton clear = new JButton("Clear…");
        var title = new JLabel("ScopeCheck");
        title.setFont(title.getFont().deriveFont(Font.BOLD, title.getFont().getSize2D()+4));
        var toolbar = line(title, Box.createHorizontalStrut(12),watch,load,export,clear);
        JPanel top = new JPanel(new BorderLayout(5,4));
        top.add(toolbar,BorderLayout.NORTH); top.add(stats);
        add(top,BorderLayout.NORTH); add(tabs); add(status,BorderLayout.SOUTH);

        pages = new Grid<>(burp, new String[]{"Method","HTTP","Resource","Media type","Linked GETs","Active"},
                new int[]{70,55,400,145,90,80}, Row::key,
                r -> new Object[]{r.method(),r.status(),r.label(),r.type(),r.links().isEmpty() ? "—" :
                        r.covered(snapshot.visited())+" / "+r.links().size(),r.candidate() == null ? "—" : "Ready"},
                r -> r.detail(snapshot.visited()),"Import captured responses or browse an in-scope application. Select an eligible row to run one HEAD check.");
        runs = new Grid<>(burp, new String[]{"Checked (UTC)","Resource","Captured","HEAD","Outcome"},new int[]{200,370,90,60,135},
                r -> r.after().url(), r -> new Object[]{r.after().time().toString(),r.after().url(),r.before().method()+" "+r.before().status(),
                r.after().status(),r.after().status()==200 ? "Headers reviewed" : "Inconclusive"},Run::compare,
                "Run an active check from the Traffic tab or from Burp's context menu. No automatic requests are sent.");
        notes = new Grid<>(burp, new String[]{"Evidence","OWASP","Check","Observation","Source","HTTP","Resource"},
                new int[]{100,65,80,250,95,55,300}, f -> f.row().key() + f.note().id(),
                f -> new Object[]{f.note().level(),f.note().category(),f.note().id(),f.note().title(),f.row().source(),
                        f.row().status(),f.row().label()},f -> f.detail() +
                        (snapshot.matched().contains(f) ? "\n\nThe same observation appeared on the captured GET and active HEAD." : ""),
                "No matching observations. Check the evidence and source filters. A blank list does not establish security.");
        cases = new Grid<>(burp, new String[]{"ID","OWASP Top 10 · 2025","Available evidence","Manual outcome"},
                new int[]{60,330,300,165},Case::id,c -> new Object[]{c.id(),c.risk(),c.signal(),ledger.manual.get(c.id())},
                c -> c.id()+"   /   "+c.risk()+"\n\n"+c.check()+"\n\nManual outcome applies to this review session. No automatic pass or fail is assigned.",
                "Select a category for a black-box test case.");
        evidence = new Grid<>(burp, new String[]{"Group","Detail","Summary","HTTP","Captured resource"},
                new int[]{115,175,280,55,320},Signals.Item::key,
                i -> new Object[]{i.signal().group(),i.signal().name(),i.signal().summary(),i.row().status(),i.row().label()},
                Signals.Item::detail, "No matching capture details. Review in-scope traffic or import the site map. JWT review is optional and applies to new captures and imports.");
        tabs.addTab("Traffic & crawl coverage",page(line(active, links),pages));
        tabs.addTab("Active results",page(line(new JLabel("Latest HEAD per URL    /    Select a result to compare with its capture.")),runs));
        tabs.addTab("Findings",page(line(kind, source, new JLabel("Search"),filter,dismiss),notes));
        tabs.addTab("Capture review",page(line(group,jwt,locate,evidenceCount),evidence));
        jwt.setToolTipText("Read bounded Bearer metadata on new captures and imports. Tokens and claim values are discarded.");
        jwt.addActionListener(e -> {
            actions.reviewJwt(jwt.isSelected());
            status.setText(jwt.isSelected() ? "JWT metadata enabled for future captures and imports. No token values retained." :
                    "JWT review off for future captures. Clear the session to remove existing summaries.");
        });
        group.addActionListener(e -> applyGroup());
        evidence.selection(() -> locate.setEnabled(evidence.selected()!=null));
        locate.addActionListener(e -> {
            var item=evidence.selected();
            if (item!=null) { tabs.setSelectedIndex(0); pages.select(item.row().key()); pages.reveal(); }
        });
        tabs.addTab("OWASP Top 10",page(line(new JLabel("Manual outcome"),outcome,
                new JLabel("    Select a category to review the external test case.")),cases));

        watch.setToolTipText("Controls Proxy and Repeater capture and the passive Scanner check. Manual actions remain available.");
        watch.addActionListener(e -> actions.watch(watch.isSelected()));
        load.addActionListener(e -> actions.loadMap());
        active.addActionListener(e -> confirm(pages.selected()));
        clear.addActionListener(e -> {
            if (JOptionPane.showConfirmDialog(this,"Clear this extension's captures, active results and manual outcomes?",
                    "ScopeCheck",JOptionPane.OK_CANCEL_OPTION) == JOptionPane.OK_OPTION) actions.clear();
        });
        export.addActionListener(e -> export());
        pages.selection(this::buttons);
        notes.selection(this::buttons);
        cases.selection(this::syncOutcome);
        outcome.addActionListener(e -> {
            var c = cases.selected();
            if (settingOutcome || c == null) return;
            ledger.manual.put(c.id(), (String)outcome.getSelectedItem());
            cases.model.fireTableRowsUpdated(cases.records.indexOf(c),cases.records.indexOf(c));
        });
        kind.addActionListener(e -> findings());
        source.addActionListener(e -> findings());
        filter.getDocument().addDocumentListener(new DocumentListener() {
            public void changedUpdate(DocumentEvent e){findings();}
            public void insertUpdate(DocumentEvent e){findings();}
            public void removeUpdate(DocumentEvent e){findings();}
        });
        dismiss.addActionListener(e -> {
            var f = notes.selected();
            if (f != null) { ledger.toggle(f); refresh(snapshot.dropped()); }
        });
        cases.replace(CASES);
        refresh(0);
    }

    private static JPanel line(Component... elements) {
        var line = new JPanel(new FlowLayout(FlowLayout.LEADING,6,3));
        for (Component c : elements) line.add(c);
        return line;
    }
    private static JPanel page(JPanel tools, Grid<?> grid) {
        JPanel page = new JPanel(new BorderLayout(4,4));
        page.add(tools, BorderLayout.NORTH);
        JScrollPane rows = new JScrollPane(grid.table);
        rows.setColumnHeaderView(grid.table.getTableHeader());
        JSplitPane split = new JSplitPane(JSplitPane.VERTICAL_SPLIT,rows,grid.detail.uiComponent());
        split.setResizeWeight(.63); split.setBorder(null);
        page.add(split);
        return page;
    }
    private void syncOutcome() {
        var c = cases.selected();
        settingOutcome = true;
        outcome.setEnabled(c != null);
        if (c != null) outcome.setSelectedItem(ledger.manual.get(c.id()));
        settingOutcome = false;
    }
    private void buttons() {
        active.setEnabled(!checking && pages.selected() != null && pages.selected().candidate() != null);
        dismiss.setEnabled(notes.selected() != null);
        dismiss.setText(kind.getSelectedIndex()==4 ? "Restore" : "Dismiss");
    }
    private void findings() {
        String q = filter.getText().strip().toLowerCase(Locale.ROOT);
        int k = kind.getSelectedIndex(), src = source.getSelectedIndex();
        notes.replace(snapshot.findings().stream()
                .filter(f -> snapshot.dismissed().contains(f) == (k == 4))
                .filter(f -> k >= 3 || f.note().level().ordinal() == k)
                .filter(f -> src == 0 || src == f.row().source().ordinal()+1 || (src == 3 && snapshot.matched().contains(f)))
                .filter(f -> q.isEmpty() || f.detail().toLowerCase(Locale.ROOT).contains(q)).toList());
        buttons();
    }
    private void applyGroup() {
        String wanted=(String)group.getSelectedItem();
        evidence.replace(group.getSelectedIndex()==0 ? details :
                details.stream().filter(i -> i.signal().group().equals(wanted)).toList());
        locate.setEnabled(evidence.selected()!=null);
        evidenceCount.setText(evidence.records.size()+" records    ·    Context only");
    }
    void busy(boolean value) { checking = value; buttons(); }
    void accept(Row row) { ledger.capture(row); }
    void completed(Run result, long dropped) {
        ledger.run(result); refresh(dropped);
        tabs.setSelectedIndex(1); runs.select(result.after().url());
        status.setText("Active HEAD returned HTTP " + result.after().status() +
                (result.after().status()==200 ? ". See Findings for observation details." : ". Inconclusive. No fallback request sent."));
    }
    void reset() {
        ledger.clear(); jwt.setSelected(false); actions.reviewJwt(false); group.setSelectedIndex(0);
        filter.setText(""); kind.setSelectedIndex(0); source.setSelectedIndex(0);
        cases.replace(CASES); syncOutcome(); refresh(0); tabs.setSelectedIndex(0);
        status.setText("Session cleared. Burp issues, history and site map are unchanged.");
    }
    void refresh(long dropped) {
        snapshot = ledger.snapshot(dropped);
        stats.setText(snapshot.stats() + ((dropped + snapshot.evicted() > 0) ?
                "    ·    " + dropped + " skipped    ·    " + snapshot.evicted() + " evicted" : ""));
        links.setText("    " + snapshot.covered() + " / " + snapshot.links().size() + " linked paths seen in captured GETs    ·    No links fetched");
        details=Signals.index(snapshot); applyGroup();
        pages.replace(snapshot.captures()); runs.replace(snapshot.runs()); findings();
    }
    void confirm(Row r) {
        if (r == null || r.candidate() == null || checking) return;
        JTextArea prompt = area(8);
        prompt.setText("Send one HEAD through Burp to this authorized URL?\n\n" + r.candidate() +
            "\n\nNo captured cookies, authorization, query, body or Origin are copied. Redirects are disabled. Other Burp rules or extensions can still modify traffic.");
        prompt.setColumns(55);
        prompt.setCaretPosition(0);
        int result = JOptionPane.showOptionDialog(this,prompt,"ScopeCheck · Active header check",
                JOptionPane.OK_CANCEL_OPTION,JOptionPane.PLAIN_MESSAGE,null,new String[]{"Send HEAD","Cancel"},"Cancel");
        if (result == 0) actions.send(r);
    }
    private void export() {
        JFileChooser dialog = new JFileChooser();
        dialog.setSelectedFile(new File("ScopeCheck.html"));
        var mask = new JCheckBox("Replace URLs with aliases",true);
        var paired = new JCheckBox("Only matched GET + HEAD findings",source.getSelectedIndex()==3);
        var options = Box.createVerticalBox();
        options.add(mask); options.add(paired);
        dialog.setAccessory(options);
        if (dialog.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return;
        Path chosen = dialog.getSelectedFile().toPath();
        Path file = chosen.toString().toLowerCase(Locale.ROOT).endsWith(".html") ? chosen : Path.of(chosen+".html");
        if (Files.exists(file) && JOptionPane.showConfirmDialog(this,"Replace the existing report?",
                "ScopeCheck",JOptionPane.YES_NO_OPTION) != JOptionPane.YES_OPTION) return;
        Snapshot data = ledger.snapshot(snapshot.dropped());
        boolean alias = mask.isSelected(), matches = paired.isSelected();
        export.setEnabled(false);
        new SwingWorker<Void,Void>() {
            @Override protected Void doInBackground() throws Exception {
                Path tmp = Files.createTempFile(file.toAbsolutePath().getParent(), ".scopecheck-", ".tmp");
                try {
                    Files.writeString(tmp,Report.html(data,alias,matches),StandardCharsets.UTF_8);
                    Files.move(tmp,file,StandardCopyOption.REPLACE_EXISTING);
                } finally { Files.deleteIfExists(tmp); }
                return null;
            }
            @Override protected void done() {
                export.setEnabled(true);
                try { get(); status.setText(matches ? "Saved report with matched observations only." : "Saved full HTML report. Dismissed entries excluded."); }
                catch (Exception ex) { status.setText("Could not save report. Check the destination and permissions."); }
            }
        }.execute();
    }
    private static JTextArea area(int lines) {
        JTextArea a = new JTextArea(lines,30);
        a.setEditable(false); a.setLineWrap(true); a.setWrapStyleWord(true);
        a.setFont(UIManager.getFont("Label.font").deriveFont(Font.PLAIN)); a.setMargin(new Insets(10,12,10,12));
        return a;
    }

    static final class Grid<T> {
        List<T> records = List.of();
        final JTable table;
        final RawEditor detail;
        private String shown;
        final AbstractTableModel model;
        final Function<T,String> key;
        final Function<T,String> describe;
        final String empty;
        Grid(UserInterface burp, String[] headers, int[] widths, Function<T,String> key, Function<T,Object[]> cells,
             Function<T,String> describe, String empty) {
            detail=burp.createRawEditor(EditorOptions.READ_ONLY, EditorOptions.WRAP_LINES);
            this.key=key; this.describe=describe; this.empty=empty;
            model = new AbstractTableModel() {
                public int getRowCount(){return records.size();}
                public int getColumnCount(){return headers.length;}
                public String getColumnName(int c){return headers[c];}
                public Object getValueAt(int r,int c){return cells.apply(records.get(r))[c];}
            };
            table = new JTable(model);
            table.setAutoCreateRowSorter(true); table.setFillsViewportHeight(true);
            table.setShowVerticalLines(false); table.setShowHorizontalLines(false);
            table.setSelectionBackground(new Color(31,91,103)); table.setSelectionForeground(Color.WHITE);
            table.setRowHeight(Math.max(24,table.getFont().getSize()+10));
            table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
            table.setPreferredScrollableViewportSize(new Dimension(750,220));
            for (int i=0;i<widths.length;i++) table.getColumnModel().getColumn(i).setPreferredWidth(widths[i]);
            selection(this::show);
        }
        void selection(Runnable r) { table.getSelectionModel().addListSelectionListener(e -> { if (!e.getValueIsAdjusting()) r.run(); }); }
        T selected() {
            int v=table.getSelectedRow();
            if (v<0 || v>=table.getRowCount()) return null;
            int i=table.convertRowIndexToModel(v);
            return i<0 || i>=records.size() ? null : records.get(i);
        }
        private void show() {
            T r=selected();
            String value=r == null ? empty : describe.apply(r);
            if (!value.equals(shown)) {
                detail.setContents(ByteArray.byteArray(value.getBytes(StandardCharsets.UTF_8)));
                detail.setCaretPosition(0);
                shown=value;
            }
        }
        void select(String target) {
            int row = 0;
            for (int i=0;i<records.size();i++) if (key.apply(records.get(i)).equals(target)) { row=table.convertRowIndexToView(i); break; }
            if (!records.isEmpty()) table.setRowSelectionInterval(row,row);
            show();
        }
        void reveal() {
            if (table.getSelectedRow()>=0) table.scrollRectToVisible(table.getCellRect(table.getSelectedRow(),0,true));
        }
        void replace(List<T> replacement) {
            T r=selected();
            String old = r==null ? null : key.apply(r);
            records=replacement; model.fireTableDataChanged(); select(old);
        }
    }
}
