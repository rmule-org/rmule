use crate::rmule::model::format_unix_timestamp;
use crate::rmule::ui::RMuleApp;
use gpui_kit::component::{
    ActiveTheme, Icon, IconName, Sizable, StyledExt as _,
    button::{Button, ButtonVariants as _},
    h_flex,
    input::Input,
    scroll::ScrollableElement,
    tag::Tag,
    v_flex,
};
use gpui_kit::prelude::FluentBuilder as _;
use gpui_kit::*;

impl RMuleApp {
    pub fn render_friends_view(&self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().colors;
        let friends = self.friends.clone();
        let selected_id = self.selected_friend_id;
        let selected_friend = friends.iter().find(|f| Some(f.id) == selected_id).cloned();

        h_flex()
            .size_full()
            .p_5()
            .gap_4()
            .child(
                v_flex()
                    .w(px(300.0))
                    .h_full()
                    .border_1()
                    .border_color(theme.border)
                    .rounded_lg()
                    .overflow_hidden()
                    .child(
                        h_flex()
                            .px_3()
                            .py_2p5()
                            .bg(theme.secondary)
                            .border_b_1()
                            .border_color(theme.border)
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_sm()
                                    .font_bold()
                                    .child(format!("Friends ({})", friends.len())),
                            )
                            .child(
                                Button::new("btn-import-friends")
                                    .xsmall()
                                    .secondary()
                                    .label("Import emfriends.met")
                                    .on_click(cx.listener(|this, _, window, cx| {
                                        this.browse_import_files(window, cx);
                                    })),
                            ),
                    )
                    .child(
                        v_flex()
                            .id("friends-list-scroll")
                            .flex_1()
                            .overflow_y_scrollbar()
                            .when(friends.is_empty(), |this| {
                                this.child(
                                    div()
                                        .p_4()
                                        .text_xs()
                                        .text_color(theme.muted_foreground)
                                        .child("No friends yet. Import emfriends.met via Import (aMule/eMule)."),
                                )
                            })
                            .children(friends.into_iter().map(|fr| {
                                let is_sel = selected_id == Some(fr.id);
                                let fid = fr.id;
                                h_flex()
                                    .id(("friend-row", fid as usize))
                                    .px_3()
                                    .py_2p5()
                                    .border_b_1()
                                    .border_color(theme.border)
                                    .cursor_pointer()
                                    .items_center()
                                    .justify_between()
                                    .bg(if is_sel {
                                        theme.accent.opacity(0.6)
                                    } else {
                                        theme.background
                                    })
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.selected_friend_id = Some(fid);
                                        cx.notify();
                                    }))
                                    .child(
                                        v_flex()
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .text_sm()
                                                    .font_semibold()
                                                    .truncate()
                                                    .child(fr.name.clone()),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(theme.muted_foreground)
                                                    .child(
                                                        fr.last_ip
                                                            .map(|ip| format!("{ip}:{}", fr.last_port))
                                                            .unwrap_or_else(|| "No IP recorded".to_string()),
                                                    ),
                                            ),
                                    )
                                    .when(fr.has_friend_slot, |row| {
                                        row.child(Tag::success().small().child("Slot"))
                                    })
                            })),
                    ),
            )
            .child(
                v_flex()
                    .flex_1()
                    .h_full()
                    .border_1()
                    .border_color(theme.border)
                    .rounded_lg()
                    .overflow_hidden()
                    .when_none(&selected_friend, |this| {
                        this.items_center().justify_center().child(
                            div()
                                .text_sm()
                                .text_color(theme.muted_foreground)
                                .child("Select a friend to view details and send messages."),
                        )
                    })
                    .when_some(selected_friend, |this, fr| {
                        let fid = fr.id;
                        this.child(
                            h_flex()
                                .px_4()
                                .py_3()
                                .bg(theme.secondary)
                                .border_b_1()
                                .border_color(theme.border)
                                .items_center()
                                .justify_between()
                                .child(
                                    v_flex()
                                        .child(div().text_sm().font_bold().child(fr.name.clone()))
                                        .child(
                                            div()
                                                .text_xs()
                                                .text_color(theme.muted_foreground)
                                                .child(format!(
                                                    "UserHash: {}  •  Last Seen: {}",
                                                    fr.hash_hex(),
                                                    format_unix_timestamp(fr.last_seen)
                                                )),
                                        ),
                                )
                                .child(
                                    Button::new("btn-toggle-friend-slot")
                                        .small()
                                        .secondary()
                                        .label(if fr.has_friend_slot {
                                            "Revoke Upload Slot"
                                        } else {
                                            "Grant Friend Slot"
                                        })
                                        .on_click(cx.listener(move |this, _, window, cx| {
                                            if this.daemon_pid.is_some() {
                                                this.dispatch_rpc(
                                                    crate::rmule::ipc::protocol::RpcRequest::ToggleFriendSlot { id: fid },
                                                    window,
                                                    cx,
                                                );
                                            } else {
                                                if let Some(f) = this.friends.iter_mut().find(|x| x.id == fid) {
                                                    f.has_friend_slot = !f.has_friend_slot;
                                                }
                                                cx.notify();
                                            }
                                        })),
                                ),
                        )
                        .child(
                            v_flex()
                                .id("friend-chat-scroll")
                                .flex_1()
                                .overflow_y_scrollbar()
                                .p_4()
                                .gap_2()
                                .when(fr.messages.is_empty(), |box_el| {
                                    box_el.child(
                                        div()
                                            .text_xs()
                                            .text_color(theme.muted_foreground)
                                            .child("No messages yet in this session."),
                                    )
                                })
                                .children(fr.messages.iter().map(|m| {
                                    h_flex()
                                        .w_full()
                                        .when(m.from_self, |r| r.justify_end())
                                        .child(
                                            v_flex()
                                                .max_w(px(420.0))
                                                .px_3()
                                                .py_2()
                                                .rounded_lg()
                                                .bg(if m.from_self {
                                                    theme.primary
                                                } else {
                                                    theme.secondary
                                                })
                                                .text_color(if m.from_self {
                                                    theme.primary_foreground
                                                } else {
                                                    theme.foreground
                                                })
                                                .child(div().text_sm().child(m.text.clone()))
                                                .child(
                                                    div()
                                                        .text_xs()
                                                        .opacity(0.75)
                                                        .child(m.timestamp.clone()),
                                                ),
                                        )
                                })),
                        )
                        .child(
                            h_flex()
                                .p_3()
                                .gap_2()
                                .border_t_1()
                                .border_color(theme.border)
                                .child(Input::new(&self.friend_msg_input).flex_1())
                                .child(
                                    Button::new("btn-send-friend-msg")
                                        .primary()
                                        .icon(Icon::new(IconName::ArrowRight))
                                        .label("Send")
                                        .on_click(cx.listener(|this, _, window, cx| {
                                            this.send_friend_message(window, cx);
                                        })),
                                ),
                        )
                    }),
            )
    }
}
